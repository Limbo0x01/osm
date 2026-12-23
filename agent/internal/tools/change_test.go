package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// notes: an app where alice may change bob's note at /open, and the ways one could wrongly believe it elsewhere.
type notes struct {
	mu       sync.Mutex
	note     map[string]string
	comments []string // newest first, "author:text"
	writes   int
	stop     context.CancelFunc // called during alice's write
}

func (n *notes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	me := map[string]string{"sid=alice-session-1": "alice", "sid=bob-session-22": "bob"}[r.Header.Get("Cookie")]
	if r.Method == "GET" {
		one := func(u string) map[string]any {
			return map[string]any{"id": 7, "mail": u + "@private.test", "note": n.note[u], "color": "red", "empty": ""}
		}
		var v any = one("bob")
		switch r.URL.Path {
		case "/users":
			v = []any{one("alice"), one("bob")}
		case "/map":
			v = map[string]any{"alice": one("alice"), "bob": one("bob")}
		case "/page":
			var cs []any
			for _, c := range n.comments {
				u, text, _ := strings.Cut(c, ":")
				cs = append(cs, map[string]string{"by": u + "@private.test", "text": text})
			}
			v = map[string]any{"owner": "bob@private.test", "comments": cs}
		case "/public":
			v = map[string]string{"note": n.note["bob"]}
		}
		json.NewEncoder(w).Encode(v)
		return
	}
	n.writes++
	b, _ := io.ReadAll(r.Body)
	var in map[string]any
	json.Unmarshal(b, &in)
	text := fmt.Sprint(in["note"])
	if s, ok := in["text"].(string); ok {
		text = s
	}
	switch r.URL.Path {
	case "/open":
		n.note["bob"] = text
		if n.stop != nil {
			n.stop()
		}
	case "/lock": // changes it, and says the account is locked
		n.note["bob"] = text
		w.WriteHeader(423)
	case "/form":
		n.note["bob"] = strings.TrimPrefix(string(b), "note=")
	case "/safe":
		if me != "bob" {
			w.WriteHeader(403)
			return
		}
		n.note["bob"] = text
	case "/mine": // answers 200, changes the caller's own
		n.note[me] = text
	case "/short": // cuts what it is given
		n.note["bob"] = text[:min(len(text), 6)]
	case "/once": // only alice's write works: bob can't put it back
		if me == "alice" {
			n.note["bob"] = text
		}
	case "/comment":
		n.comments = append([]string{me + ":" + text}, n.comments...)
	}
	fmt.Fprint(w, "{}")
}

func change(t *testing.T) (*Tools, *notes, func(path, read, field, body string) Result) {
	needNet(t)
	n := &notes{note: map[string]string{"alice": "hi, alice", "bob": `it's "bob" & co`}, comments: []string{"bob:first"}}
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	tl, _ := shop(t)
	tl.AllowChanges = true
	return tl, n, func(path, read, field, body string) Result {
		b, _ := json.Marshal(map[string]string{"owner": "bob", "attacker": "alice", "read_url": srv.URL + read, "field": field, "method": "PATCH", "url": srv.URL + path, "body": body})
		return tl.Call(context.Background(), "prove_change", string(b))
	}
}

func TestProveChange(t *testing.T) {
	t.Parallel()
	const body = `{"note":"{{osm}}"}`
	for _, tc := range []struct {
		name, path, read, field, body, want string
		writes                              int // sent to the target
	}{
		{"open", "/open", "/bob", "note", body, "PROVEN: IDOR: alice can change bob's note with PATCH", 2},
		{"open, in a list", "/open", "/users", "1.note", `{"note":"{{osm}}","id":7,"color":"red"}`, "PROVEN: ", 2},
		{"checked", "/safe", "/bob", "note", body, "NOT PROVEN: bob's note didn't change (the write got HTTP 403)", 1},
		{"her own", "/mine", "/bob", "note", body, "NOT PROVEN: bob's note didn't change (the write got HTTP 200). It may have changed something of alice's own", 1},
		{"her own, in a list", "/mine", "/users", "0.note", body, "nothing private to bob is beside", 0},
		{"her own, beside his", "/mine", "/map", "alice.note", body, "it may be alice's to change", 0},
		{"a comment", "/comment", "/page", "comments.0.text", `{"text":"{{osm}}"}`, "is another object now", 2},
		{"cut", "/short", "/bob", "note", body, "NOT PROVEN: bob's note changed, but not to the value", 2},
		{"public", "/open", "/public", "note", body, "nothing private to bob", 0},
		{"empty", "/open", "/bob", "empty", `{"empty":"{{osm}}"}`, "is empty now", 0},
		{"a number", "/open", "/bob", "id", `{"id":"{{osm}}"}`, "isn't a text field", 0},
		{"mail", "/open", "/bob", "mail", `{"mail":"{{osm}}"}`, "the body sets mail", 0},
		{"another field than it watches", "/open", "/bob", "color", body, "watch the one you change", 0},
		{"mail in the body", "/open", "/bob", "note", `{"note":"{{osm}}","em\u0061il":"x@y.test"}`, "the body sets email", 0},
		{"another value", "/open", "/bob", "note", `{"note":"{{osm}}","color":"blue"}`, "couldn't undo", 0},
		{"an unknown value", "/open", "/bob", "note", `{"note":"{{osm}}","bio":"x"}`, "couldn't undo", 0},
		{"no marker", "/open", "/bob", "note", `{"note":"x"}`, "exactly one field", 0},
		{"an escaped marker", "/open", "/bob", "note", `{"note":"\u007b{osm}}"}`, "plainly", 0},
		{"a risky address", "/account/delete", "/bob", "note", body, "can't be undone", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, n, call := change(t)
			r := call(tc.path, tc.read, tc.field, tc.body)
			if !strings.Contains(r.Out, tc.want) || n.writes != tc.writes {
				t.Errorf("%d writes, want %d and %q:\n%s", n.writes, tc.writes, tc.want, r.Out)
			}
			if ok := r.Verdict != nil && r.Verdict.OK; ok != strings.HasPrefix(tc.want, "PROVEN") {
				t.Errorf("verdict %+v", r.Verdict)
			}
			if tc.path != "/comment" && n.note["bob"] != `it's "bob" & co` && tc.path != "/short" {
				t.Errorf("left as %q", n.note["bob"])
			}
		})
	}
}

func TestProveChangeSaysWhenItIsNotPutBack(t *testing.T) {
	t.Parallel()
	_, _, call := change(t)
	r := call("/once", "/bob", "note", `{"note":"{{osm}}"}`)
	if !strings.HasPrefix(r.Out, "NOT PUT BACK") || !r.Verdict.OK || !strings.Contains(r.Verdict.Claim, `was "it's \"bob\" & co"`) {
		t.Fatalf("%s\n%+v", r.Out, r.Verdict)
	}
}

func TestProveChangePutsBackAfterStop(t *testing.T) {
	t.Parallel()
	tl, n, _ := change(t)
	srv := httptest.NewServer(n)
	defer srv.Close()
	ctx, stop := context.WithCancel(context.Background())
	n.mu.Lock() // the server's goroutine reads it
	n.stop = stop
	n.mu.Unlock()
	r := tl.proveChange(ctx, "bob", "alice", srv.URL+"/bob", "note", "PATCH", srv.URL+"/open", `{"note":"{{osm}}"}`)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.note["bob"] != `it's "bob" & co` || !strings.Contains(r.Out, "Put back") {
		t.Fatalf("left as %q\n%s", n.note["bob"], r.Out)
	}
}

func TestProveChangePutsBackWhenLocked(t *testing.T) {
	t.Parallel()
	_, n, call := change(t)
	r := call("/lock", "/bob", "note", `{"note":"{{osm}}"}`)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.note["bob"] != `it's "bob" & co` || !strings.Contains(r.Out, "STOPPED") {
		t.Fatalf("left as %q\n%s", n.note["bob"], r.Out)
	}
}

func TestProveChangeAsks(t *testing.T) {
	t.Parallel()
	tl, n, call := change(t)
	tl.AllowChanges = false
	if r := call("/open", "/bob", "note", `{"note":"{{osm}}"}`); r.Blocked == "" || strings.Contains(string(tl.Schema()), "prove_change") {
		t.Errorf("nobody to ask: %+v", r)
	}
	asked := ""
	tl.Ask = func(_ context.Context, tool, in string) bool { asked = tool + " " + in; return false }
	if r := call("/open", "/bob", "note", `{"note":"{{osm}}"}`); r.Blocked == "" || !strings.Contains(asked, "to put it back") || !strings.Contains(asked, "/open as alice") {
		t.Errorf("asked %q: %+v", asked, r)
	}
	if n.writes != 0 {
		t.Errorf("%d writes without a yes", n.writes)
	}
	if !strings.Contains(string(tl.Schema()), "prove_change") || !json.Valid(tl.Schema()) || tl.ReadOnly("prove_change", asked) {
		t.Error("with a user to ask it is offered, and is never read-only")
	}
	if tl.Plan = true; call("/open", "/bob", "note", `{"note":"{{osm}}"}`).Blocked == "" || strings.Contains(string(tl.Schema()), "prove_change") {
		t.Error("plan mode")
	}
}
