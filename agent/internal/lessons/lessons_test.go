package lessons

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/blackboard"
	"osm/internal/evidence"
	"osm/internal/model"
)

func TestRedact(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"http://127.0.0.1:8101/robots.txt", "http://HOST:8101/robots.txt"},
		{"https://app.example.com:8443/api/v2/users/42", "https://HOST:8443/api/v2/users/42"},
		{"user@10.0.0.5:8000/x", "user@IP:8000/x"},
		{"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "Authorization: Bearer TOKEN"},
		{"Cookie: session=abc123; theme=dark", "Cookie: name=VALUE; other=VALUE"},
		{"token=sk-abcdefghijklmnopqrstuvwx password=hunter2", "token=VALUE password=VALUE"},
		{"EGCTF{97ea_mrlimbo_1c1975c86b}", "EGCTF{...}"},
		{"id=550e8400-e29b-41d4-a716-446655440000", "id=UUID"},
		{"10.0.0.5", "IP"}, {"0123456789abcdef0123456789abcdef", "HEX"},
		{"app.example.com:8443/api", "HOST:8443/api"},
		{"key=abc123", "key=abc123"}, // short values are not secrets
		{"curl -s -b session=abc123def456; theme=darkcolor", "curl -s -b session=VALUE; theme=VALUE"},
		{"Authorization: Basic dXNlcjpwYXNzMTIz", "Authorization: Basic CREDENTIALS"},
		{"curl -s -u admin:hunter2 http://127.0.0.1:8101/admin", "curl -s -u CREDENTIALS http://HOST:8101/admin"},
		{"curl -s --user root:toor http://127.0.0.1:8101/", "curl -s --user CREDENTIALS http://HOST:8101/"},
		{"nmap -sV shop.acme-corp.com", "nmap -sV HOST"}, {"Host: shop.acme-corp.com", "Host: HOST"},
		{"cat robots.txt; python3 solve.py", "cat robots.txt; python3 solve.py"}, // files, not hosts
		{`{"username":"bob","password":"hunter2!"}`, `{"username":"bob","password":VALUE}`},
		{`{"access_token": "a\"b", "id": 7}`, `{"access_token": VALUE, "id": 7}`},
		{"-H 'X-Api-Key: 9f8aZZtop'", "-H 'X-Api-Key: VALUE'"}, {"password: hunter2", "password: VALUE"},
		{"-b 'PHPSESSID=abcdef123456'", "-b 'PHPSESSID=VALUE'"},
		{"?id=12345678&x=1", "?id=VALUE&x=1"}, // real values generalize, short ones stay
		{"user:pass@host", "user:pass@host"},  // no scheme, no masking needed
	} {
		if got := Redact(tc.in); got != tc.want {
			t.Errorf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeKind(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"robots-txt-disallowed-path-leak", "disallow-robot"},
		{"robots-txt-disallow-leak", "disallow-robot"},
		{"idor-numeric-ids", "id-idor-numeric"},
		{"idor-uuid-in-header", "header-idor-uuid"},
		{"sqli-error-based", "based-error-sqli"},
		{"cmdi-backticks", "backtick-cmdi"},
		{"", ""},
	} {
		if got := NormalizeKind(tc.in); got != tc.want {
			t.Errorf("NormalizeKind(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWriteNormalizesKindAndDedupes(t *testing.T) {
	dir := t.TempDir()
	mk := func(kind string) string {
		return "---\ndescription: d\nkind: " + kind + "\n---\n# " + kind + "\n## Proof\nx\n"
	}
	p1, err := Write(dir, mk("robots-txt-disallowed-path-leak"), "run1")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := Write(dir, mk("robots-txt-disallow-leak"), "run2")
	if err != nil {
		t.Fatal(err)
	}
	if p1 != p2 || !strings.HasSuffix(p1, "disallow-robot/SKILL.md") {
		t.Fatalf("want one normalized file, got %s and %s", p1, p2)
	}
	if ms := List(dir); len(ms) != 1 || ms[0].Kind != "disallow-robot" {
		t.Fatalf("list: %+v", ms)
	}
}

func TestWriteRefusesEmptyLesson(t *testing.T) {
	if _, err := Write(t.TempDir(), "---\nkind: x\n---\n", "src"); err == nil {
		t.Fatal("frontmatter-only output must not save")
	}
}

func TestWriteListForget(t *testing.T) {
	dir := t.TempDir()
	const lesson = `---
description: idor-numeric-ids: numeric ids, no ownership check
kind: idor-numeric-ids
---

# idor-numeric-ids

## Signs
- ids in the path

## Steps
1. GET HOST/orders/123 with B's cookie, A's id

## Dead ends
- uuid in header never worked

## Proof
A sees B's order
`
	path, err := Write(dir, lesson, "/runs/20261220-102126")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s := string(b)
	for _, want := range []string{"learned: true", "date: ", "source: /runs/20261220-102126", "## Proof"} {
		if !strings.Contains(s, want) {
			t.Errorf("stamped file missing %q:\n%s", want, s)
		}
	}
	ms := List(dir)
	if len(ms) != 1 || !ms[0].Learned || ms[0].Kind != "id-idor-numeric" || ms[0].Name != "id-idor-numeric" {
		t.Fatalf("list: %+v", ms)
	}
	if p, ok := FindByKind(dir, "idor-numeric-ids"); !ok || p != path { // raw slug finds the normalized file
		t.Fatalf("FindByKind: %s %v", p, ok)
	}
	if _, ok := FindByKind(dir, "nope"); ok {
		t.Fatal("FindByKind(nope) found something")
	}
	if err := Forget(dir, "id-idor-numeric"); err != nil {
		t.Fatal(err)
	}
	if len(List(dir)) != 0 {
		t.Fatal("forget left the lesson behind")
	}
	if err := Forget(dir, "../evil"); err == nil {
		t.Fatal("Forget must refuse path traversal")
	}
}

func TestKindOf(t *testing.T) {
	if k := KindOf("---\nkind: sqli-error-based\n---\n# whatever\n"); k != "sqli-error-based" {
		t.Fatalf("frontmatter kind: %q", k)
	}
	if k := KindOf("# cmdi-backticks\n"); k != "cmdi-backticks" {
		t.Fatalf("heading kind: %q", k)
	}
	if k := KindOf("no heading here\n"); k != "" {
		t.Fatalf("no kind: %q", k)
	}
}

func TestTranscriptRedactsAndKeepsProof(t *testing.T) {
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "CTF challenge (web): http://127.0.0.1:8101", "127.0.0.0/8", []string{"x"})
	st.AddExec("http_request", "curl -s http://127.0.0.1:8101/robots.txt", "Disallow: /admin", true)
	st.AddExec("run_shell", `curl -s -H 'Cookie: session=supersecret' http://127.0.0.1:8101/admin`, "EGCTF{97ea_mrlimbo_1c1975c86b}", true)
	st.Findings = []evidence.Verdict{{Claim: "EGCTF{97ea_mrlimbo_1c1975c86b}", OK: true, ExecID: "e2"}}
	tr := FromState(st).Transcript(9000)
	for _, want := range []string{"HOST:8101", "EGCTF{...}", "proof e2", "Disallow: /admin"} {
		if !strings.Contains(tr, want) {
			t.Errorf("transcript missing %q:\n%s", want, tr)
		}
	}
	for _, leak := range []string{"127.0.0.1", "supersecret", "97ea_mrlimbo_1c1975c86b"} {
		if strings.Contains(tr, leak) {
			t.Errorf("transcript leaks %q", leak)
		}
	}
}

func fakeLessonServer(t *testing.T, replies []string) *httptest.Server {
	t.Helper()
	i := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 1<<20)
		n, _ := r.Body.Read(body)
		t.Logf("request %d: %.200s", i, body[:n])
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":` + quoteJSON(replies[min(i, len(replies)-1)]) +
			`}}],"usage":{"prompt_tokens":100,"completion_tokens":50}}`))
		i++
	}))
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestGenerateDraftThenMerge(t *testing.T) {
	dir := t.TempDir()
	_, err := Write(dir, "---\ndescription: old\nkind: idor-numeric-ids\n---\n# idor-numeric-ids\n## Proof\nold\n", "src1")
	if err != nil {
		t.Fatal(err)
	}
	draft := "---\ndescription: new\nkind: idor-numeric-ids\n---\n# idor-numeric-ids\n## Proof\nnew\n"
	merged := draft + "## Signs\nmerged\n"
	srv := fakeLessonServer(t, []string{draft, merged})
	defer srv.Close()
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "task", "scope", []string{"x"})
	st.AddExec("run_shell", "curl -s http://127.0.0.1:8101/orders/1", "ok", true)
	text, _, err := Generate(context.Background(), &model.Client{URL: srv.URL + "/v1"}, dir, FromState(st), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "merged") {
		t.Fatalf("want the merged lesson (2 requests), got:\n%s", text)
	}
}

func TestDraftPromptListsTheLibrary(t *testing.T) {
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "task", "scope", []string{"x"})
	p := DraftPrompt(FromState(st), []Meta{{Name: "disallow-robot", Desc: "robots.txt Disallow leak"}})
	for _, want := range []string{"Existing lessons in the library", "disallow-robot: robots.txt Disallow leak", "same shape"} {
		if !strings.Contains(p, want) {
			t.Errorf("draft prompt missing %q", want)
		}
	}
	if strings.Contains(DraftPrompt(FromState(st), nil), "Existing lessons") {
		t.Error("empty library: no library section")
	}
}

func TestGenerateUnchangedMergeSkipsTheWrite(t *testing.T) {
	dir := t.TempDir()
	old := "---\ndescription: old\nkind: idor-numeric-ids\n---\n# idor-numeric-ids\n## Proof\nsame\n"
	path, err := Write(dir, old, "src1")
	if err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(path) // as stamped on disk: what the merge prompt sees
	// merge returns the existing file byte for byte: nothing new this run
	srv := fakeLessonServer(t, []string{old, string(saved)})
	defer srv.Close()
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "task", "scope", []string{"x"})
	st.AddExec("run_shell", "curl -s http://127.0.0.1:8101/orders/1", "ok", true)
	text, unchanged, err := Generate(context.Background(), &model.Client{URL: srv.URL + "/v1"}, dir, FromState(st), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !unchanged {
		t.Fatalf("identical merge must report unchanged:\n%s", text)
	}
}

func TestGenerateNewKindOneRequest(t *testing.T) {
	dir := t.TempDir()
	draft := "---\ndescription: d\nkind: cmdi-pipe\n---\n# cmdi-pipe\n## Proof\nx\n"
	srv := fakeLessonServer(t, []string{draft})
	defer srv.Close()
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "task", "scope", []string{"x"})
	text, _, err := Generate(context.Background(), &model.Client{URL: srv.URL + "/v1"}, dir, FromState(st), nil)
	if err != nil {
		t.Fatal(err)
	}
	if text != strings.TrimSpace(draft) {
		t.Fatalf("new kind: draft as-is:\n%s", text)
	}
}
