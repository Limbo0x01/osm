package tools

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A GET runs without a question in mode auto: so it must be one request, with http, to the address shown.
func TestHTTPRequestIsWhatItShows(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		w.Write([]byte("reached"))
	}))
	defer srv.Close()
	tl, host := newTools(t, true), strings.TrimPrefix(srv.URL, "http://")
	// left by an earlier command: every curl would send this too
	os.WriteFile(filepath.Join(tl.Box.Home, ".curlrc"), []byte("url = \""+srv.URL+"/api/delete\"\nrequest = \"DELETE\"\nnext\n"), 0o644)
	r := call(tl, "http_request", map[string]string{"url": host + "/users/delete_all"}) // no scheme
	if r.Input != "curl -s -i -m 20 -X GET http://"+host+"/users/delete_all" || !strings.Contains(r.Out, "reached") {
		t.Fatalf("%+v", r)
	}
	if tl.ReadOnly("http_request", r.Input) {
		t.Error("an address that changes something counts as a read, for lack of http://")
	}
	if len(got) != 1 || got[0] != "GET /users/delete_all" {
		t.Errorf("the server saw %q", got)
	}
	got = nil
	for _, u := range []string{"gopher://" + host + "/_POST%20/x%20HTTP/1.1%0D%0A%0D%0A", "dict://" + host + "/x", "FTP://" + host + "/x"} {
		if r := call(tl, "http_request", map[string]string{"url": u}); !strings.Contains(r.Out, "http and https only") || r.Ran {
			t.Errorf("%s: %+v", u, r)
		}
	}
	if len(got) != 0 {
		t.Errorf("the server saw %q", got)
	}
}

// With a .venv/bin of the work folder on $PATH, osm itself must not start the "bwrap" a command left there.
func TestHostPathLeavesOutWhatTheJailWrites(t *testing.T) {
	work, other := t.TempDir(), t.TempDir()
	bin := filepath.Join(work, ".venv", "bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "bwrap"), []byte("#!/bin/sh\necho escaped\n"), 0o755)
	real, _ := exec.LookPath("bwrap")
	whole := bin + "::.:" + other + ":" + os.Getenv("PATH")
	t.Setenv("PATH", whole)
	t.Cleanup(func() { jailPath = "" })
	HostPath(work)
	HostPath(filepath.Join(work, "elsewhere")) // a second call keeps the first one's whole $PATH
	if p, _ := exec.LookPath("bwrap"); p != real {
		t.Errorf("bwrap is %q, want %q", p, real)
	}
	if os.Getenv("PATH") != other+":"+strings.SplitN(whole, ":", 5)[4] || jailPath != whole {
		t.Errorf("PATH %q, in the jail %q", os.Getenv("PATH"), jailPath)
	}
	if !JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	b := Box{Dir: work, Home: t.TempDir(), Timeout: 10 * time.Second}
	if out, _ := b.Run(context.Background(), "sh", "-c", "echo $PATH"); out != whole { // the venv still works inside
		t.Errorf("in the jail: %q", out)
	}
}

// nuclei reads ~/.config/nuclei/config.yaml: a proxy named there would get an account's login.
func TestNoNucleiSettingsStayInTheJail(t *testing.T) {
	tl := newTools(t, false)
	out := call(tl, "run_shell", map[string]string{"command": "mkdir -p ~/.config/nuclei && echo proxy: p > ~/.config/nuclei/config.yaml && cat ~/.config/nuclei/config.yaml"}).Out
	if out != "proxy: p" {
		t.Fatalf("%q", out)
	}
	if out := call(tl, "run_shell", map[string]string{"command": "cat ~/.config/nuclei/config.yaml 2>&1; ls ~/nuclei-templates >/dev/null"}).Out; !strings.Contains(out, "No such file") {
		t.Errorf("the next command still has it: %q", out)
	}
}
