package tools

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Caido's whole documentation, for questions the guide doesn't answer: github.com/caido/documentation, CC BY 4.0,
// packed by caidodocs/build.py.
//
//go:embed caidodocs/docs.jsonl.gz
var caidoDocsGz []byte

type docSection struct {
	page, head, text string
	words            map[string]float64 // how often each word is in it; its titles count more
	size             float64
}

var (
	docWord = regexp.MustCompile(`[a-z0-9_]{2,}`)
	docStop = regexp.MustCompile(`^(the|an|and|or|of|to|in|on|for|is|are|do|does|how|what|can|you|my|me|it|with|caido|this|that|use|using|from|show|tell)$`)
)

// docWords: s as search words, with the commonest endings off, so "scopes" finds "scope" and "replaying" "replay".
func docWords(s string) (out []string) {
	for _, w := range docWord.FindAllString(strings.ToLower(s), -1) {
		if docStop.MatchString(w) {
			continue
		}
		for _, end := range []string{"ing", "es", "ed", "s", "e"} {
			if b, ok := strings.CutSuffix(w, end); ok && len(b) > 3 {
				w = b
				break
			}
		}
		out = append(out, w)
	}
	return out
}

var caidoDocs = sync.OnceValue(func() (out []docSection) {
	z, err := gzip.NewReader(bytes.NewReader(caidoDocsGz))
	if err != nil {
		return nil
	}
	sc := bufio.NewScanner(z)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var x [3]string
		if json.Unmarshal(sc.Bytes(), &x) != nil {
			continue
		}
		d := docSection{page: x[0], head: x[1], text: x[2], words: map[string]float64{}}
		for n, s := range map[float64]string{1: d.text, 4: d.page, 5: d.head} {
			for _, w := range docWords(s) {
				d.words[w] += n
				d.size += n
			}
		}
		out = append(out, d)
	}
	return out
})

// searchDocs ranks the sections by BM25, best first.
func searchDocs(query string) []docSection {
	docs, qs := caidoDocs(), docWords(query)
	slices.Sort(qs)
	qs = slices.Compact(qs)
	mean := 0.0
	for _, d := range docs {
		mean += d.size / float64(len(docs))
	}
	score := make([]float64, len(docs))
	for _, q := range qs {
		in := 0.0
		for _, d := range docs {
			if d.words[q] > 0 {
				in++
			}
		}
		for i, d := range docs {
			if n := d.words[q]; n > 0 {
				score[i] += math.Log(1+(float64(len(docs))-in+0.5)/(in+0.5)) * n * 2.2 / (n + 1.2*(0.25+0.75*d.size/mean))
			}
		}
	}
	var order []int
	for i := range docs {
		if score[i] > 0 {
			order = append(order, i)
		}
	}
	slices.SortStableFunc(order, func(a, b int) int {
		if score[a] > score[b] {
			return -1
		} else if score[a] < score[b] {
			return 1
		}
		return 0
	})
	var out []docSection
	for _, i := range order {
		out = append(out, docs[i])
	}
	return out
}

func (d docSection) title() string {
	if d.head == "" {
		return d.page
	}
	return d.page + " > " + d.head
}

func (t *Tools) caidoDocs(ctx context.Context, query string) Result {
	in := "caido docs " + query
	if r, ok := t.allowed(ctx, "caido_docs", in); !ok {
		return r
	}
	found := searchDocs(query)
	if len(found) == 0 {
		return Result{Input: in, Out: "(Caido's documentation has nothing on that; try other words)"}
	}
	var b strings.Builder
	const room = MaxOut - 700 // the rest: titles
	i := 0
	for ; i < len(found) && i < 4 && b.Len() < room-300; i++ {
		text := []rune(found[i].text)
		if left := room - b.Len(); len(text) > left {
			text = append(text[:left], '…')
		}
		b.WriteString("## " + found[i].title() + "\n" + string(text) + "\n\n")
	}
	for j, d := range found[i:min(len(found), i+5)] {
		if j == 0 {
			b.WriteString("More, to search by title:")
		}
		b.WriteString("\n- " + d.title())
	}
	return Result{Input: in, Out: t.Box.Limit(strings.TrimSpace(b.String()), 0)}
}
