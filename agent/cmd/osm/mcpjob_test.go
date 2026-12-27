package main

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"osm/internal/tools"
)

// The whole way: an agent speaks MCP to the built program, has the job's tools and no way around its checks.
func TestMCPGivesAnAgentTheJobsTools(t *testing.T) {
	if !tools.JailWorks() || tools.NetJailWorks() != nil {
		t.Skip("the sandbox is not usable here")
	}
	exe := filepath.Join(t.TempDir(), "osm")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "hello FLAG{seen_it_here}") }))
	defer srv.Close()
	home, run, jailHome := t.TempDir(), filepath.Join(t.TempDir(), "run"), t.TempDir()
	t.Setenv("HOME", home)
	cmd := exec.Command(exe, "-mcp", "-url", srv.URL, "-scope", "127.0.0.1", "-fmt", "FLAG{...}", "-out", run, "-endpoint", "http://127.0.0.1:1/v1", "-home", jailHome, "-max-calls", "3")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	var log strings.Builder
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := &rpc{t: t, in: in, out: bufio.NewReader(out)}
	if l := r.ask("initialize", `{}`); !strings.Contains(l, "Call job first") {
		t.Fatal(l)
	}
	if l := r.ask("tools/list", `{}`); !strings.Contains(l, `"http_request"`) || !strings.Contains(l, `"answer"`) || strings.Contains(l, "start_goal") {
		t.Fatal(l)
	}
	if x, bad := r.tool("job", `{}`); bad || !strings.Contains(x, srv.URL) || !strings.Contains(x, "FLAG{...}") {
		t.Fatal(x)
	}
	get := func(u string) string {
		x, _ := r.tool("http_request", `{"method":"GET","url":"`+u+`","body":""}`)
		return x
	}
	// another run whose folder has the same name comes and goes: it must not take this one's home away
	other := exec.Command(exe, "-mcp", "-task", "x", "-dir", t.TempDir(), "-out", filepath.Join(t.TempDir(), "run"), "-endpoint", "http://127.0.0.1:1/v1", "-home", jailHome)
	if out, err := other.CombinedOutput(); !strings.Contains(string(out), `"status":"unsolved"`) {
		t.Fatalf("%v %s", err, out)
	}
	if x := get("http://198.51.100.7/"); !strings.Contains(x, "scope") {
		t.Fatal(x)
	}
	if x, _ := r.tool("answer", `{"text":"FLAG{seen_it_here}"}`); !strings.Contains(x, "Not accepted") {
		t.Fatal("a flag no tool returned: " + x)
	}
	if x := get(srv.URL); !strings.Contains(x, "seen_it_here") {
		t.Fatal(x)
	}
	if x, _ := r.tool("answer", `{"text":"It is FLAG{seen_it_here}"}`); !strings.Contains(x, "Accepted: FLAG{seen_it_here}") {
		t.Fatal(x)
	}
	get(srv.URL + "/a")
	if x := get(srv.URL + "/b"); !strings.Contains(x, "cap") && !strings.Contains(x, "not run") {
		t.Fatal("past -max-calls: " + x)
	}
	in.Close()
	if err := cmd.Wait(); err != nil || !strings.Contains(log.String(), `"flag":"FLAG{seen_it_here}"`) {
		t.Fatal(err, log.String())
	}
}
