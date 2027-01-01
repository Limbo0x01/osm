package tools

import (
	"strings"
	"testing"
)

func TestPathSpots(t *testing.T) {
	markers := []string{"m0", "m1", "m2", "m3", "m4", "m5", "m6"}
	spots := pathSpots("https://acme.test/article/123?x=1#frag", markers)
	if len(spots) != 3 {
		t.Fatalf("want 3 spots (2 segments + appended), got %d: %+v", len(spots), spots)
	}
	if spots[1].probe != "https://acme.test/article/m1?x=1" {
		t.Errorf("segment probe = %s", spots[1].probe)
	}
	if !strings.Contains(spots[1].ready, marker) || !strings.Contains(spots[1].ready, "%3Cimg") {
		t.Errorf("ready address lacks payload shape/marker: %s", spots[1].ready)
	}
	if spots[2].probe != "https://acme.test/article/123/m2?x=1" {
		t.Errorf("appended probe = %s", spots[2].probe)
	}
	// Long paths are bounded to the last six segments plus the appended one.
	long := pathSpots("https://acme.test/a/b/c/d/e/f/g/h", markers)
	if len(long) != maxPathSegments+1 {
		t.Errorf("long path spots = %d, want %d", len(long), maxPathSegments+1)
	}
	if !strings.Contains(long[0].probe, "/a/b/m0/") {
		t.Errorf("only the last six segments are probed: %s", long[0].probe)
	}
	// Root path: only the appended segment.
	root := pathSpots("https://acme.test/", markers)
	if len(root) != 1 || root[0].probe != "https://acme.test/m0" {
		t.Errorf("root spots = %+v", root)
	}
}

func TestHeaderSpots(t *testing.T) {
	spots := headerSpots("https://acme.test/x", []string{"h0", "h1", "h2"})
	if len(spots) != 3 || spots[0].header != "Referer" || spots[1].header != "User-Agent" || spots[2].header != "X-Forwarded-For" {
		t.Fatalf("header spots = %+v", spots)
	}
	got := reflectedSpots(spots, "hello h1 world")
	if len(got) != 1 || got[0].header != "User-Agent" {
		t.Errorf("reflected = %+v", got)
	}
	if got := reflectedSpots(spots, "nothing here"); len(got) != 0 {
		t.Errorf("false reflection: %+v", got)
	}
}
