package tools

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// xss_spots: dalfox also tries the address path itself and the headers a page may echo, not only parameters. osm
// probes those spots with harmless unique markers (never a payload) and names the ones that come back, each with a
// ready prove_xss address. Bounded: one baseline, one request per path segment (at most six) plus one appended
// segment, and one request carrying all three header markers.

const maxPathSegments = 6

var spotHeaders = []string{"Referer", "User-Agent", "X-Forwarded-For"}

type spot struct {
	what   string // e.g. `path segment 2 ("123")`, `header Referer`
	probe  string // address to fetch (path spots), or the page address (header spots)
	marker string
	ready  string // ready prove_xss address, path spots only
	header string // header name, header spots only
}

// pathSpots: one candidate per segment (last maxPathSegments), plus one appended segment. Markers are supplied by
// the caller so tests are deterministic; each candidate gets its own.
func pathSpots(rawURL string, markers []string) []spot {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	segs := strings.Split(u.Path, "/")
	var idx []int
	for i, s := range segs {
		if s != "" {
			idx = append(idx, i)
		}
	}
	if len(idx) > maxPathSegments {
		idx = idx[len(idx)-maxPathSegments:]
	}
	payload := url.PathEscape("<img src=x onerror=") + marker + url.PathEscape(">")
	var out []spot
	next := 0
	mark := func() string {
		m := markers[next%len(markers)]
		next++
		return m
	}
	build := func(parts []string) string {
		// Built by hand: a ready segment is already escaped, and url.URL would escape its % again.
		out := u.Scheme + "://" + u.Host + strings.Join(parts, "/")
		if u.RawQuery != "" {
			out += "?" + u.RawQuery
		}
		return out
	}
	for _, i := range idx {
		m := mark()
		probe := append([]string{}, segs...)
		probe[i] = m
		ready := append([]string{}, segs...)
		ready[i] = payload
		out = append(out, spot{
			what:   fmt.Sprintf("path segment %d (%q)", i, segs[i]),
			probe:  build(probe),
			marker: m,
			ready:  build(ready),
		})
	}
	m := mark()
	probeParts := append(append([]string{}, segs...), m)
	if segs[len(segs)-1] == "" {
		probeParts = append(append([]string{}, segs[:len(segs)-1]...), m)
	}
	readyParts := append(append([]string{}, probeParts[:len(probeParts)-1]...), payload)
	out = append(out, spot{what: "an appended path segment", probe: build(probeParts), marker: m, ready: build(readyParts)})
	return out
}

func headerSpots(rawURL string, markers []string) []spot {
	var out []spot
	for i, h := range spotHeaders {
		out = append(out, spot{what: "header " + h, probe: rawURL, marker: markers[i%len(markers)], header: h})
	}
	return out
}

// reflectedSpots: which spots' markers came back in an answer, in spot order.
func reflectedSpots(spots []spot, answer string) []spot {
	var out []spot
	for _, s := range spots {
		if s.marker != "" && strings.Contains(answer, s.marker) {
			out = append(out, s)
		}
	}
	return out
}

func (t *Tools) xssSpots(ctx context.Context, name, rawURL string) Result {
	in := "GET " + rawURL + " as " + name + " (path and header spots)"
	a, err := t.login(name, rawURL)
	if err != nil {
		return t.refuse(in, err.Error())
	}
	if r, ok := t.allowed(ctx, "xss_spots", in); !ok {
		return r
	}
	markers := make([]string, 0, maxPathSegments+1+len(spotHeaders))
	for i := 0; i < maxPathSegments+1+len(spotHeaders); i++ {
		markers = append(markers, fmt.Sprintf("osmspot%dx%d", number(), i))
	}
	base, _ := t.fetch(ctx, a, "GET", rawURL, "")
	baseKey := status(base) + "/" + fmt.Sprint(len(bodyOf(base)))
	sent := 1
	var leads []string
	changed := func(out string) bool {
		return status(out)+"/"+fmt.Sprint(len(bodyOf(out))) != baseKey
	}
	for _, s := range pathSpots(rawURL, markers) {
		if t.stopped(rawURL) || ctx.Err() != nil {
			break
		}
		out, _ := t.fetch(ctx, a, "GET", s.probe, "")
		sent++
		switch {
		case strings.Contains(out, s.marker):
			leads = append(leads, fmt.Sprintf("- %s reflects: prove it with prove_xss on %s", s.what, s.ready))
		case changed(out):
			leads = append(leads, fmt.Sprintf("- %s changes the answer (status/size), no reflection seen: a weaker lead, try prove_xss on %s", s.what, s.ready))
		}
	}
	// One request with all three header markers; account headers of the same name are replaced for this probe only.
	ha := a
	ha.Headers = map[string]string{}
	for k, v := range a.Headers {
		skip := false
		for _, h := range spotHeaders {
			if strings.EqualFold(k, h) {
				skip = true
			}
		}
		if !skip {
			ha.Headers[k] = v
		}
	}
	hspots := headerSpots(rawURL, markers[maxPathSegments+1:])
	for _, s := range hspots {
		v := s.marker
		if s.header == "Referer" {
			v = "https://acme.test/" + s.marker
		}
		ha.Headers[s.header] = v
	}
	out, _ := t.fetch(ctx, ha, "GET", rawURL, "")
	sent++
	for _, s := range reflectedSpots(hspots, out) {
		leads = append(leads, fmt.Sprintf("- %s reflects: a header XSS lead; prove_xss cannot set headers, so confirm by hand or with request_as-style header control if available", s.what))
	}
	if len(leads) == 0 {
		return Result{Input: in, Out: fmt.Sprintf("No path segment or header (Referer, User-Agent, X-Forwarded-For) reflected a harmless marker, and no segment changed the answer. %d requests sent. Leads only: nothing was proven.", sent)}
	}
	return Result{Input: in, Out: fmt.Sprintf("XSS spots worth proving (%d requests, harmless markers only):\n%s\nOnly prove_xss PROVEN counts.", sent, strings.Join(leads, "\n"))}
}
