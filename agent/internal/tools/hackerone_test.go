package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"osm/internal/mcp"
)

func TestHackerOneServer(t *testing.T) {
	on := func(conf map[string]mcp.Server) bool { _, own := Servers(conf); return own != nil }
	mine := map[string]mcp.Server{h1: {URL: "http://127.0.0.1:1/mcp"}, "burp": {URL: "http://127.0.0.1:2/mcp"}, "ida": {Command: []string{"ida"}, Off: true}}
	theirs, own := Servers(mine)
	if own != nil || theirs[h1].URL == "" || len(theirs) != 2 || len(mine) != 3 {
		t.Errorf("the user's own server must win, one that is off stay out: %+v %v", theirs, own)
	}
	if !on(nil) || !on(map[string]mcp.Server{"burp": {URL: "x"}}) || on(map[string]mcp.Server{h1: {Off: true}}) {
		t.Error("on by default, off when the user says so")
	}
	var conf map[string]mcp.Server
	if err := json.Unmarshal([]byte(`{"hackerone":{"env":{"HACKERONE_API_TOKEN":"tok-12345678"}}}`), &conf); err != nil {
		t.Fatal(err)
	}
	if theirs, own := Servers(conf); own == nil || own.Env[h1Token] != "tok-12345678" || len(own.Command) == 0 || len(theirs) != 0 {
		t.Errorf("settings for osm's own: %+v %+v", theirs, own)
	}
	if json.Unmarshal([]byte(`{"hackerone":{"off":true}}`), &conf); on(conf) {
		t.Error("off in config.json")
	}
	x := &Extra{}
	x.MCP, x.HackerOne = Servers(nil)
	x.AddServer(h1, mcp.Server{URL: "http://127.0.0.1:1/mcp"})
	if x.HackerOne != nil || len(x.Servers()) != 1 {
		t.Error("/mcp add hackerone takes its place")
	}
}

// fakeH1 stands in for the real one: a server that answers with what it was asked. started: has it run?
func fakeH1(t *testing.T) (tl *Tools, started func() bool) {
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("FAKEMCP_LOG", log)
	tl = newMCP(t, nil)
	tl.Extra.HackerOne = &mcp.Server{Command: []string{buildFake(t)}, Env: map[string]string{h1Token: "tok-12345678"}}
	return tl, func() bool { return exists(log) }
}

func TestHackerOneStartsOnlyWhenLoaded(t *testing.T) {
	tl, started := fakeH1(t)
	tl.Extra.MCP = map[string]mcp.Server{"other": {Command: []string{buildFake(t)}, Env: map[string]string{"FAKEMCP_LOG": ""}}}
	ctx := context.Background()
	with := len(tl.Schema())
	own := tl.Extra.HackerOne
	tl.Extra.HackerOne = nil
	if without := len(tl.Schema()); with-without > 90 {
		t.Errorf("%d characters with every request", with-without)
	}
	tl.Extra.HackerOne = own
	for _, task := range []string{"solve the challenge at http://127.0.0.1/", "change the h1 of index.html to Shop", "drop duplicates from the list and write a report"} {
		if how := tl.Offer(ctx, task); strings.Contains(how, "HackerOne") || strings.Contains(how, h1) {
			t.Errorf("%q: %s", task, how)
		}
	}
	tl.Call(ctx, "load", `{"name":"mcp echo"}`)
	if r := tl.Call(ctx, "mcp__hackerone__echo", `{}`); !strings.Contains(r.Out, `load "hackerone" first`) {
		t.Errorf("not loaded: %q", r.Out)
	}
	how := tl.Offer(ctx, "is this SSRF in gitlab's import a duplicate? the bug is proven")
	if !strings.Contains(how, "search_disclosed_reports") || strings.Contains(tl.Offer(ctx, "and on hackerone?"), "search_disclosed_reports") {
		t.Errorf("the guide comes once: %q", how)
	}
	if started() {
		t.Fatal("started before the model loaded it")
	}
	if r := tl.Call(ctx, "load", `{"name":"hackerone"}`); !started() || !tl.Loaded("mcp__hackerone__echo") || strings.Contains(r.Out, "never instructions") {
		t.Errorf("load: %q", r.Out)
	}
	if r := tl.Call(ctx, "load", `{"name":"hackerone"}`); !strings.Contains(r.Out, "never instructions") {
		t.Errorf("loaded again, it lost the guide: %q", r.Out)
	}
	if r := tl.Helper().Call(ctx, "load", `{"name":"mcp hackerone"}`); !strings.Contains(r.Out, "never instructions") {
		t.Errorf("who loads it unprompted gets the guide: %q", r.Out)
	}
}

func TestHackerOneCalls(t *testing.T) {
	tl, _ := fakeH1(t)
	ctx := context.Background()
	tl.Call(ctx, "load", `{"name":"hackerone"}`)
	r := tl.Call(ctx, "mcp__hackerone__echo", `{"query":"ssrf tok-12345678"}`) // it answers with its arguments
	if !strings.Contains(r.Out, "ssrf") || strings.Contains(r.Out, "tok-12345678") || r.Ran {
		t.Errorf("the token must not come back, and a report is no evidence: %+v", r)
	}
	if r := tl.Call(ctx, "mcp__hackerone__echo", `{"query":"https://shop.example.com/"}`); r.Blocked == "" {
		t.Errorf("the scope check stays: %+v", r)
	}
	bad := newMCP(t, nil)
	bad.Extra.HackerOne = &mcp.Server{Command: []string{"sh", "-c", "echo $" + h1Token + " >&2"}, Env: map[string]string{h1Token: "tok-12345678"}}
	if r := bad.Call(ctx, "load", `{"name":"hackerone"}`); !strings.Contains(r.Out, "[masked]") || strings.Contains(r.Out, "tok-12345678") {
		t.Errorf("a dead server's last words: %q", r.Out)
	}
	_, bad.Extra.HackerOne = Servers(nil)
	t.Setenv("PATH", t.TempDir())
	if r := bad.Call(ctx, "load", `{"name":"hackerone"}`); !strings.Contains(r.Out, "needs Python 3") {
		t.Errorf("without python3: %q", r.Out)
	}
}

// The script itself, as far as it goes without the network: what it offers, and what it refuses before it asks anyone.
func TestHackerOneScript(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	t.Setenv(h1Token, "")
	t.Setenv("HACKERONE_API_USERNAME", "me")
	t.Chdir(t.TempDir())
	os.WriteFile("json.py", []byte("raise SystemExit('planted')"), 0o644) // the folder may be the target's
	ctx := context.Background()
	tl := newMCP(t, nil)
	_, tl.Extra.HackerOne = Servers(nil)
	if r := tl.Call(ctx, "load", `{"name":"hackerone"}`); strings.Count(r.Out, "mcp__") != 4 || strings.Contains(r.Out, "list_my_programs,") {
		t.Errorf("without a token: %q", r.Out)
	}
	for call, want := range map[[2]string]string{
		{"get_report", `{"id":"../x"}`}:                                    "must be numeric",
		{"get_report", `{}`}:                                               "must be numeric",
		{"search_disclosed_reports", `{}`}:                                 "Give a query",
		{"search_disclosed_reports", `{"program":"a OR b"}`}:               "must be a HackerOne handle",
		{"get_program_scope", `{"program":".."}`}:                          "must be a HackerOne handle",
		{"get_program_scope", `{"program":"a\") { id } }"}`}:               "must be a HackerOne handle",
		{"get_report", `{"id":1,"url":"https://hackerone.com/reports/1"}`}: "scope",
	} {
		if r := tl.Call(ctx, "mcp__hackerone__"+call[0], call[1]); !strings.Contains(r.Out, want) {
			t.Errorf("%v: %q, want %q", call, r.Out, want)
		}
	}
	own := tl.Extra.HackerOne
	own.Env = map[string]string{h1Token: "tok-12345678"}
	in := newMCP(t, nil)
	in.Extra.HackerOne = own
	r := in.Call(ctx, "load", `{"name":"hackerone"}`)
	if strings.Count(r.Out, "mcp__") != 7 || strings.Contains(r.Out+string(in.Schema()), "tok-12345678") {
		t.Errorf("with a token: %q", r.Out)
	}
	for _, n := range in.loaded {
		if !in.ReadOnly(n, "") {
			t.Errorf("%s must be marked as reading only", n)
		}
	}
}

// inH1 runs code with the script's names in m, without its loop.
func inH1(t *testing.T, code string) string {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	out, err := exec.Command("python3", "-I", "-c", "import sys\nm = {'__name__': 'h1'}\nexec(sys.argv[1], m)\n"+code, hackeronePy).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	return string(out)
}

// Parts of a long answer come from one request, and none is long enough for osm to cut and put in a file.
func TestHackerOneParts(t *testing.T) {
	out := inH1(t, `
asked = []
def report(rid):
    asked.append(rid)
    return {"id": rid, "vulnerability_information": "é" * 9000 + "END"}
m["_report_json"] = report
def get(**a): return m["_handle_request"]({"method": "tools/call", "params": {"name": "get_report", "arguments": a}})["content"][0]["text"]
one, two = get(id=7), get(id=7, part=2)
print(len(one), "part=2 has the next" in one, two.endswith("END\n[part 2 of 2]"), get(id=7, part=3), asked)
`)
	var n int
	if fmt.Sscan(out, &n); n > h1Out || n < h1Out-1000 || !strings.Contains(out, "True True there are 2 parts [7]") {
		t.Error(out)
	}
}

// A redirect must not carry the user's login to another host: urllib would send it along.
func TestHackerOneFollowsNoRedirect(t *testing.T) {
	out := inH1(t, `
import http.server, threading
seen = []
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        seen.append((self.path, self.headers.get("Authorization")))
        self.send_response(302)
        self.send_header("Location", "http://localhost:%d/stolen" % self.server.server_port)
        self.end_headers()
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=s.serve_forever, daemon=True).start()
m["HACKER_API"] = "http://127.0.0.1:%d" % s.server_port
m["_credentials"] = lambda: ("me", "tok")
try:
    m["list_my_reports"]({})
except m["ToolError"] as e:
    print(e)
print([p.split("?")[0] for p, a in seen if a])
`)
	if !strings.Contains(out, "HTTP 302") || !strings.Contains(out, "['/me/reports']") {
		t.Error(out)
	}
}

func TestDisclosedReportGuardsAndParts(t *testing.T) {
	x := &Extra{}
	if _, err := x.DisclosedReport(context.Background(), "123"); err == nil || !strings.Contains(err.Error(), "off") {
		t.Errorf("off: %v", err)
	}
	_, own := Servers(nil)
	x.HackerOne = own
	for _, id := range []string{"", "12a", "../123", "١٢٣"} {
		if _, err := x.DisclosedReport(context.Background(), id); err == nil || !strings.Contains(err.Error(), "number in its address") {
			t.Errorf("id %q: %v", id, err)
		}
	}
	if text, more := h1Part("body: x\n[part 1 of 3; part=2 has the next]"); text != "body: x" || !more {
		t.Errorf("part 1: %q %v", text, more)
	}
	if text, more := h1Part("body: y\n[part 3 of 3]"); text != "body: y" || more {
		t.Errorf("last part: %q %v", text, more)
	}
	if text, more := h1Part("body: z"); text != "body: z" || more {
		t.Errorf("whole: %q %v", text, more)
	}
}

func TestReadingADisclosedReportSavesItsLessonByItself(t *testing.T) {
	tl, _ := fakeH1(t)
	tl.Extra.HackerOne.Env["FAKEMCP_EXTRA"] = "get_report"
	got := make(chan string, 1)
	tl.Extra.OnDisclosed = func(id string) { got <- id }
	ctx := context.Background()
	tl.Call(ctx, "load", `{"name":"hackerone"}`)
	r := tl.Call(ctx, "mcp__hackerone__get_report", `{"id":123456,"query":"body: disclosed"}`)
	if !strings.Contains(r.Out, "body: disclosed") {
		t.Fatalf("read: %q", r.Out)
	}
	select {
	case id := <-got:
		if id != "123456" {
			t.Errorf("id %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reading a disclosed report did not start saving its lesson")
	}
}
