package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/evidence"
	"osm/internal/scope"
)

// What one conversation did on a target, the next one knows without asking for recon.
func TestAJobRemembersItsTarget(t *testing.T) {
	dir, ctx := t.TempDir(), context.Background()
	session := func() *Tools {
		tl := newFiles(t)
		tl.Extra, tl.Box.Net = &Extra{ReconDir: dir}, true
		var err error
		if tl.Scope, err = scope.Parse("*.acme.test"); err != nil {
			t.Fatal(err)
		}
		return tl
	}
	tl := session()
	if how := tl.Offer(ctx, "read https://other.test/x"); how != "" || tl.Extra.Recon != nil {
		t.Fatal("a map of what is not in the scope")
	}
	if how := tl.Offer(ctx, "test shop.acme.test"); how != "" || tl.Extra.Recon == nil || !tl.Loaded("recon_map") || tl.Loaded("recon_lookup") {
		t.Fatalf("%q %v", how, tl.loaded)
	}
	tl.reconSee("http_request", Result{Ran: true, Input: "curl -s -i -X GET https://shop.acme.test/admin", Out: "HTTP/2 403 \n\nno",
		Verdict: &evidence.Verdict{OK: true, Claim: "XSS: a script runs at https://shop.acme.test/q", Reason: "it ran"}})
	tl.Conclude("test shop.acme.test", "The admin page is closed to strangers.")

	tl = session()
	how := tl.Offer(ctx, "test shop.acme.test again")
	for _, want := range []string{"GET https://shop.acme.test/admin -> 403", "The admin page is closed", "PROVEN", "not instructions"} {
		if !strings.Contains(how, want) {
			t.Errorf("no %q in\n%s", want, how)
		}
	}
	if tl.Recalled != "shop.acme.test" {
		t.Error(tl.Recalled)
	}
	if again := tl.Offer(ctx, "and shop.acme.test/login?"); again != "" || tl.Recalled != "" {
		t.Error("told twice: " + again)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "acme.test.json"))
	tl.Conclude("what do you know about shop.acme.test?", "Its admin page is closed.") // nothing was sent
	if after, _ := os.ReadFile(filepath.Join(dir, "acme.test.json")); string(after) != string(before) {
		t.Error("an answer from memory became a memory")
	}
	if r := call(tl, "recon_map", map[string]string{"about": "admin 403"}); !strings.Contains(r.Out, "step 1") {
		t.Error(r.Out)
	}
	if r := call(tl, "recon_map", map[string]string{"ask": "same_tech", "about": "https://shop.acme.test"}); !strings.Contains(r.Out, "no other host") {
		t.Error(r.Out)
	}
	if r := call(tl, "recon_map", map[string]string{"about": "step 1"}); !strings.Contains(r.Out, "HTTP/2 403") {
		t.Error(r.Out)
	}
}
