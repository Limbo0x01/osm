package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// xssParams: the parameter names XSS most often hides in. Guessing these on a page that shows none is cheap and
// finds reflected values no link or script named.
var xssParams = []string{"q", "s", "search", "id", "lang", "keyword", "query", "page", "keywords", "year", "view", "email", "type", "name", "p", "month", "image", "list_type", "url", "terms", "categoryid", "key", "login", "begindate", "enddate"}

// guessCandidates: rawURL with each missing xssParams name set to its own harmless marker, in batches of five, so a
// whole page costs a baseline and five requests. Names already in the address are skipped: they are known, not hidden.
func guessCandidates(rawURL, token string) (batches []string, markers map[string]string, err error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, nil, fmt.Errorf("not a plain http(s) URL")
	}
	have := u.Query()
	markers = map[string]string{}
	var missing []string
	for i, name := range xssParams {
		if have.Has(name) {
			continue
		}
		markers[name] = fmt.Sprintf("osm%02d%s", i, token)
		missing = append(missing, name)
	}
	for start := 0; start < len(missing); start += 5 {
		q := u.Query()
		for _, name := range missing[start:min(start+5, len(missing))] {
			q.Set(name, markers[name])
		}
		v := *u
		v.RawQuery = q.Encode()
		batches = append(batches, v.String())
	}
	return batches, markers, nil
}

// reflectedParams: which markers came back in the answer, in xssParams order.
func reflectedParams(answer string, markers map[string]string) []string {
	var out []string
	for _, name := range xssParams {
		if m, ok := markers[name]; ok && strings.Contains(answer, m) {
			out = append(out, name)
		}
	}
	return out
}

// changedAnswer: the answer differs from the baseline beyond the markers themselves (status, or size by more than a
// few bytes of dates and counters), so something in the batch was read even though nothing reflected.
func changedAnswer(base, answer string, markers map[string]string) bool {
	if status(base) != status(answer) {
		return true
	}
	strip := func(s string) int {
		for _, m := range markers {
			s = strings.ReplaceAll(s, m, "")
		}
		return len(bodyOf(s))
	}
	d := strip(answer) - strip(base)
	return d > 64 || d < -64
}

// guessXSSParams tries the top XSS parameter names a page doesn't already show, with a harmless marker each, and
// names only the ones that reflect or change the answer: leads for prove_xss, never a payload itself.
func (t *Tools) guessXSSParams(ctx context.Context, accountName, rawURL string) Result {
	rawURL = tidy.Replace(strings.TrimSpace(rawURL))
	in := "GET " + rawURL + " as " + accountName + ", guessing hidden XSS parameters"
	a, err := t.login(accountName, rawURL)
	if err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	b := make([]byte, 4)
	rand.Read(b)
	batches, markers, err := guessCandidates(rawURL, hex.EncodeToString(b))
	if err != nil {
		return t.refuse(in, err.Error())
	}
	if len(batches) == 0 {
		return Result{Input: in, Out: "Every guessed name is already in the address: nothing hidden to try. prove_xss the ones it shows."}
	}
	if r, ok := t.allowed(ctx, "guess_xss_params", in); !ok {
		return r
	}
	start := time.Now()
	base, code := t.fetch(ctx, a, "GET", rawURL, "")
	if code != 0 {
		return Result{Input: in, Ran: true, Exit: code, Took: time.Since(start), Out: "The page didn't answer: " + t.Box.Limit(base, 0)}
	}
	answers := make([]string, len(batches))
	slots := make(chan struct{}, t.atOnce())
	var wg sync.WaitGroup
	for i, batch := range batches {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			answers[i], _ = t.fetch(ctx, a, "GET", batch, "")
		}()
	}
	wg.Wait()
	requests := 1 + len(batches)
	var leads []string
	for i, answer := range answers {
		hit := reflectedParams(answer, markers)
		for _, name := range hit {
			leads = append(leads, fmt.Sprintf("- ?%s= reflects its marker: prove_xss %s", name, withParam(rawURL, name)))
		}
		if len(hit) == 0 && changedAnswer(base, answer, markers) {
			// something in this batch was read: narrow it down one by one, five requests at most
			for _, name := range batchNames(i, markers) {
				one, _ := t.fetch(ctx, a, "GET", withValue(rawURL, name, markers[name]), "")
				requests++
				if strings.Contains(one, markers[name]) {
					leads = append(leads, fmt.Sprintf("- ?%s= reflects its marker: prove_xss %s", name, withParam(rawURL, name)))
				} else if changedAnswer(base, one, markers) {
					leads = append(leads, fmt.Sprintf("- ?%s= changes the answer without reflecting: read what it does, then prove_xss %s if a value comes back", name, withParam(rawURL, name)))
				}
			}
		}
	}
	head := fmt.Sprintf("Guessed %d hidden parameter names in %d requests. ", len(markers), requests)
	if len(leads) == 0 {
		head += "None reflected or changed the answer: no hidden XSS parameter here."
	} else {
		slices.Sort(leads)
		head += "Leads (a marker reflecting is not XSS yet; only prove_xss PROVEN counts):\n" + strings.Join(slices.Compact(leads), "\n")
	}
	return Result{Input: in, Ran: true, Took: time.Since(start), Out: head}
}

func batchNames(batch int, markers map[string]string) []string {
	var missing []string
	for _, name := range xssParams {
		if _, ok := markers[name]; ok {
			missing = append(missing, name)
		}
	}
	return missing[batch*5 : min(batch*5+5, len(missing))]
}

func withValue(rawURL, name, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func withParam(rawURL, name string) string {
	return withValue(rawURL, name, "<img src=x onerror={{osm}}>")
}
