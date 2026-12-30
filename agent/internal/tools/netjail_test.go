package tools

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
socket.socket(socket.AF_UNIX).connect("\0osm-test-display"); print("REACH" + "ED")'`}) // Python 3.13+ quotes the line in its error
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

// In a lab a server in the jail answers a target that calls it. The jail still can't call anybody there.
func TestALabsTargetCanCallBack(t *testing.T) {
	t.Parallel()
	needNet(t)
	var own netip.Prefix                                       // the main address: Docker rewrites who calls when this machine calls itself in a container network
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil { // sends nothing
		as, _ := net.InterfaceAddrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == c.LocalAddr().(*net.UDPAddr).AddrPort().Addr() {
				own = p
			}
		}
		c.Close()
	}
	if !own.IsValid() {
		t.Skip("no network")
	}
	l, err := net.Listen("tcp", own.Addr().String()+":0") // a service there that the jail must not reach
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	for _, back := range []bool{true, false} {
		wait := map[bool]string{true: "25", false: "4"}[back] // a busy machine starts it late; the one call ends it
		free, _ := net.Listen("tcp", ":0")
		_, mine, _ := net.SplitHostPort(free.Addr().String())
		free.Close()
		b := newTools(t, true).box()
		if b.Scope, _ = scope.Parse("127.0.0.1"); back {
			b.Back = []netip.Prefix{own}
		}
		out := make(chan string)
		go func() {
			s, _ := b.Run(context.Background(), "bash", "-c", "echo called >a; timeout "+wait+" python3 -c 'import http.server as h; h.HTTPServer((\"\", "+mine+"), h.SimpleHTTPRequestHandler).handle_request()' 2>/dev/null & "+strings.Replace(reach, "ADDR", `("`+host+`", `+port+`)`, 1)+"\nwait")
			out <- s
		}()
		got := ""
		for end := time.Now().Add(map[bool]time.Duration{true: 25, false: 4}[back] * time.Second); got == "" && time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if r, err := (&http.Client{Timeout: time.Second}).Get("http://" + own.Addr().String() + ":" + mine + "/a"); err == nil {
				b, _ := io.ReadAll(r.Body)
				r.Body.Close()
				got = string(b)
			}
		}
		if (got == "called\n") != back {
			t.Errorf("lab %v: got %q", back, got)
		}
		if s := <-out; strings.Contains(s, "REACHED") || !strings.Contains(s, "cut") {
			t.Errorf("lab %v: the jail went out: %s", back, s)
		}
	}
}

func TestContainersHereAreThisMachine(t *testing.T) {
	at := func(list string) bool {
		sc, err := scope.Parse(list)
		if err != nil {
			t.Fatal(err)
		}
		return Here(sc)
	}
	for list, want := range map[string]bool{"127.0.0.1": true, "8.8.8.8": false, "0.0.0.0/0": false, "127.0.0.1,192.0.2.0/24": false} {
		if at(list) != want {
			t.Errorf("%s: want %v", list, want)
		}
	}
	nets := LabNets()
	if len(nets) == 0 {
		t.Skip("no container network is up")
	}
	n := nets[0].Masked()
	wider := netip.PrefixFrom(n.Addr(), n.Bits()-1).String()
	for list, want := range map[string]bool{n.String(): true, "127.0.0.1," + n.String(): true, n.Addr().Next().Next().String(): true, wider: false, n.String() + ",8.8.8.8": false} {
		if at(list) != want {
			t.Errorf("%s: want %v", list, want)
		}
	}
}

func TestALabsOwnAddressInACommand(t *testing.T) {
	nets := LabNets()
	if len(nets) == 0 {
		t.Skip("no container network is up")
	}
	tl := newFiles(t)
	tl.Scope, _ = scope.Parse("127.0.0.1")
	mine := nets[0].Addr().String()
	for _, lab := range []bool{true, false} {
		tl.Extra = &Extra{Lab: lab}
		for cmd, ok := range map[string]bool{"curl http://127.0.0.1/ -d 'u=http://" + mine + ":4455/x'": lab, "curl http://" + mine + "9/": false, "curl http://evil.test/" + mine: false} {
			if err := tl.checkCommand(cmd); (err == nil) != ok {
				t.Errorf("lab %v, %s: %v", lab, cmd, err)
			}
		}
	}
}
