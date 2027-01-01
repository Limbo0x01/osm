package tools

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestGuessCandidates(t *testing.T) {
	want := []string{"q", "s", "search", "id", "lang", "keyword", "query", "page", "keywords", "year", "view", "email", "type", "name", "p", "month", "image", "list_type", "url", "terms", "categoryid", "key", "login", "begindate", "enddate"}
	if !slices.Equal(xssParams, want) {
		t.Fatalf("xssParams = %v, want the top 25 %v", xssParams, want)
	}
	batches, markers, err := guessCandidates("https://acme.test/find?q=shoes&x=1", "abcd1234")
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) != 24 {
		t.Fatalf("markers = %d, want 24 (q already present)", len(markers))
	}
	if _, ok := markers["q"]; ok {
		t.Fatal("q already in the address must be skipped")
	}
	if len(batches) != 5 { // 24 names, five a batch: a baseline and five requests
		t.Fatalf("batches = %d, want 5", len(batches))
	}
	seen := map[string]bool{}
	for _, batch := range batches {
		u, err := url.Parse(batch)
		if err != nil || u.Host != "acme.test" || u.Query().Get("q") != "shoes" || u.Query().Get("x") != "1" {
			t.Fatalf("batch lost the address: %s", batch)
		}
		for name, values := range u.Query() {
			if m, ok := markers[name]; ok {
				if values[0] != m || seen[name] {
					t.Fatalf("%s = %q, want its marker once", name, values[0])
				}
				seen[name] = true
			}
		}
	}
	if len(seen) != 24 {
		t.Fatalf("batched %d names, want 24", len(seen))
	}
	if _, _, err := guessCandidates("ftp://acme.test/", "abcd1234"); err == nil {
		t.Fatal("non-http address accepted")
	}
}

func TestReflectedParams(t *testing.T) {
	_, markers, _ := guessCandidates("https://acme.test/", "abcd1234")
	answer := "results for " + markers["search"] + " and " + markers["q"]
	if got := reflectedParams(answer, markers); !slices.Equal(got, []string{"q", "search"}) {
		t.Fatalf("reflected = %v, want [q search] in list order", got)
	}
	if got := reflectedParams("nothing here", markers); len(got) != 0 {
		t.Fatalf("reflected = %v, want none", got)
	}
	base := "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("a", 200)
	same := "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("a", 200) + markers["q"]
	if changedAnswer(base, same, markers) {
		t.Fatal("a reflected marker alone is not a change")
	}
	bigger := "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("a", 400)
	if !changedAnswer(base, bigger, markers) {
		t.Fatal("a much bigger answer is a change")
	}
	other := "HTTP/1.1 302 Found\r\n\r\n" + strings.Repeat("a", 200)
	if !changedAnswer(base, other, markers) {
		t.Fatal("another status is a change")
	}
}
