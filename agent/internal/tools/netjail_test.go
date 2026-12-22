package tools

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"osm/internal/scope"
)

// needNet skips where pasta or nft is missing, except in CI, where setup.sh must have made them work.
func needNet(t *testing.T) {
	t.Helper()
	if err := NetJailWorks(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
}

// reach tries a TCP connection from python: the text check can't see it, so only the sandbox can stop it.
const reach = `python3 - <<'P'
import socket
for dev in (None, "each"):
    for name in ([None] if dev is None else [n for _, n in socket.if_nameindex()]):
        s = socket.socket(); s.settimeout(1)
        try:
            if name: s.setsockopt(socket.SOL_SOCKET, 25, name.encode()) # SO_BINDTODEVICE skips the routing table
            s.connect(ADDR); print("REACHED", name)
        except OSError as e: print("cut", e)
P`

func TestNetworkReachesOnlyTheScope(t *testing.T) {
	t.Parallel()
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	try := func(allow, addr string) string {
		tl := newTools(t, true)
		tl.Scope, _ = scope.Parse(allow)
		return call(tl, "run_shell", map[string]string{"command": strings.Replace(reach, "ADDR", addr, 1)}).Out
	}
	local := `("` + host + `", ` + port + `)`
	if out := try("127.0.0.1", local); !strings.Contains(out, "REACHED None") {
		t.Fatalf("in scope, not reached: %s", out)
	}
	if out := try("0.0.0.0/0,::/0", local); !strings.Contains(out, "REACHED None") {
		t.Fatalf("a scope of everything holds loopback too: %s", out)
	}
	if out := try("localhost", local); !strings.Contains(out, "REACHED None") {
		t.Fatalf("in scope by name, not reached: %s", out)
	}
	if out := try("192.0.2.1", local); strings.Contains(out, "REACHED") || !strings.Contains(out, "cut") {
		t.Fatalf("the host's loopback is out of scope: %s", out)
	}
	t0 := time.Now()
	if out := try("127.0.0.1", `("192.0.2.1", 80)`); strings.Contains(out, "REACHED") || !strings.Contains(out, "No route to host") {
		t.Fatalf("out of scope: %s", out)
	}
	if d := time.Since(t0); d > 8*time.Second {
		t.Fatalf("a cut connection should fail at once, took %v", d)
	}
}

func TestNetworkJailCutsAbstractSockets(t *testing.T) {
	t.Parallel()
	needNet(t)
	l, err := net.Listen("unix", "@osm-test-display") // as X11's @/tmp/.X11-unix/X0
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	tl := newTools(t, true)
	r := call(tl, "run_shell", map[string]string{"command": `python3 -c '
import socket
socket.socket(socket.AF_UNIX).connect("\0osm-test-display"); print("REACHED")'`})
	if strings.Contains(r.Out, "REACHED") || !strings.Contains(r.Out, "refused") {
		t.Fatalf("a host abstract socket is reachable: %s", r.Out)
	}
}

func TestNetworkJailStaysAJail(t *testing.T) {
	t.Parallel()
	needNet(t)
	tl := newTools(t, true)
	r := call(tl, "run_shell", map[string]string{"command": `grep CapEff /proc/self/status; id -u; touch /etc/x 2>&1; PATH=$PATH:/usr/sbin nft flush ruleset 2>&1 | head -1; exit 7`})
	for _, want := range []string{"CapEff:\t0000000000000000", "Read-only file system", "not permitted"} {
		if !strings.Contains(r.Out, want) {
			t.Fatalf("want %q in %s", want, r.Out)
		}
	}
	if r.Exit != 7 {
		t.Fatalf("exit code lost: %+v", r)
	}
	tl.Box.Timeout = time.Second
	t0 := time.Now()
	if r := call(tl, "run_shell", map[string]string{"command": "echo started; sleep 30 | cat"}); time.Since(t0) > 5*time.Second || !strings.HasPrefix(r.Out, "started") || !strings.Contains(r.Out, "timed out") {
		t.Fatalf("took %v: %+v", time.Since(t0), r)
	}
}

func TestNoPastaMeansNoNetworkNotTheHosts(t *testing.T) {
	bin := t.TempDir()
	for _, n := range []string{"bash", "sh"} {
		os.Symlink("/bin/"+n, bin+"/"+n)
	}
	t.Setenv("PATH", bin)
	if _, err := netTool("pasta"); err == nil {
		t.Skip("pasta is in /usr/sbin here")
	}
	out, code := Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true, Timeout: 5 * time.Second}.Run(context.Background(), "echo", "RAN")
	if code != 125 || strings.Contains(out, "RAN") || !strings.Contains(out, "setup.sh") {
		t.Fatalf("got %d %q", code, out)
	}
}
