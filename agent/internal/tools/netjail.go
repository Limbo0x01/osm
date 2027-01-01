package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"osm/internal/scope"
)

// A job with network gets its own network namespace, not the host's: pasta (the passt package) carries its traffic
// out through ordinary sockets, and nftables rules inside it allow only the scope's addresses. The command runs in a
// nested user namespace, so it can't change those rules. This is what holds for hosts the text check can't see
// (python sockets, sqlmap -u, a redirect), and it cuts abstract unix sockets, the X11 display's among them, which
// belong to the network namespace and not to the filesystem.
//
// netScript, in order: a holder makes the namespaces and says its pid; pasta attaches to them; the holder loads the
// rules and becomes the jail. (pasta can't start the jail itself: it drops a capability nesting needs.)
// Everything stays in one process group; pasta leaves when the namespace does.
const netScript = `pasta=$1 fwd=$2; shift 2
exec 5>&1 6<&0
coproc J { exec bwrap --bind / / --dev-bind /dev /dev --unshare-user --uid 0 --gid 0 --unshare-net --cap-add ALL --die-with-parent -- bash -c '
	nft=$1 hosts=$2 rules=$3; shift 3
	echo $$
	read -r go && [ "$go" = go ] || exit 125
	exec >&5 5>&- <&6 6<&-
	echo "0 0" 2>/dev/null >/proc/sys/net/ipv4/ping_group_range
	"$nft" "$rules" || { echo "(network sandbox: the firewall rules did not load)"; exit 125; }
	exec 7<<<"$hosts"
	exec "$@"' holder "$@"; }
pid=$J_PID
read -r ns <&"${J[0]}" || { echo "(network sandbox: no network namespace)"; exit 125; }
if ! err=$("$pasta" --config-net -q --no-map-gw -T "$fwd" -U "$fwd" "$ns" 2>&1 5>&- 6<&- </dev/null); then
	echo "(network sandbox: pasta: $err)"
	exit 125
fi
echo go >&"${J[1]}"
exec 5>&- 6<&- >/dev/null
wait "$pid"`

// netTool finds pasta or nft; nft lives in sbin, which a user's $PATH may lack.
func netTool(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath(filepath.Join("/usr/sbin", name)); err == nil {
		return p, nil
	}
	return "", errors.New(name + " is not installed: run agent/setup.sh")
}

// NetJailWorks: nil when a job can get network, else why not. It starts one, so it is the real thing that is tested.
func NetJailWorks() error {
	dir, err := os.MkdirTemp("", "osm-net-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	sc, _ := scope.Parse("127.0.0.1")
	out, code := Box{Dir: dir, Home: dir, Net: true, Scope: sc, Timeout: 10 * time.Second}.Run(context.Background(), "echo", "net-ok")
	if code != 0 || out != "net-ok" {
		return errors.New(out)
	}
	return nil
}

// wildNames: names under the scope's *.domains in the command, in files of the work folder it names, and seen before.
func (b Box) wildNames(argv []string) []string {
	text := strings.Join(argv, " ")
	if !b.Scope.Wild() {
		return nil
	}
	names := b.Scope.NamesIn(text)
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\n'\"=<>|;&()", r) }) {
		p := w
		if !filepath.IsAbs(p) {
			p = filepath.Join(b.Dir, p)
		}
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() && st.Size() < 1<<20 && strings.HasPrefix(p, b.Dir+"/") {
			text, _ := os.ReadFile(p)
			names = append(names, b.Scope.NamesIn(string(text))...)
		}
	}
	for i := len(b.Names) - 1; i >= 0; i-- { // newest first
		names = append(names, b.Names[i])
	}
	seen := map[string]bool{}
	names = slices.DeleteFunc(names, func(n string) bool { dup := seen[n]; seen[n] = true; return dup })
	return names[:min(len(names), maxHosts)]
}

// LabNets: this machine's addresses in the container networks that are up. A lab's target calls back there.
func LabNets() (nets []netip.Prefix) {
	all, _ := net.Interfaces()
	for _, i := range all {
		if i.Flags&net.FlagRunning == 0 || !dockerRE.MatchString(i.Name) {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				nets = append(nets, p)
			}
		}
	}
	return nets
}

var dockerRE = regexp.MustCompile(`^(docker0|br-[0-9a-f]{12})$`) // not br-lan, which has other people's machines

// Here: the scope allows nothing but this machine and containers on it. A VPN may have taken over some of a container network's
// addresses, and those are somebody else's: the way the system would send there decides.
func Here(sc scope.Scope) bool {
	return sc.Only(func(p netip.Prefix) bool {
		c, err := net.Dial("udp", netip.AddrPortFrom(p.Addr(), 9).String()) // sends nothing
		if err != nil {
			return false
		}
		defer c.Close()
		from := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		return slices.ContainsFunc(LabNets(), func(n netip.Prefix) bool { return n.Addr() == from && n.Bits() <= p.Bits() && n.Contains(p.Addr()) })
	})
}

// checkCommand is the scope's text check. In a lab a command may name this machine's own address in a container network,
// to put it into a payload; the firewall lets nothing connect there.
func (t *Tools) checkCommand(c string) error {
	if t.Extra != nil && t.Extra.Lab {
		for _, p := range LabNets() {
			c = regexp.MustCompile(`\b`+regexp.QuoteMeta(p.Addr().String())+`\b`).ReplaceAllString(c, "localhost")
		}
	}
	return t.Scope.CheckCommand(c)
}

// netCommand wraps the jail's argv (bwrap's, without a network flag) in a namespace that reaches only the scope.
func (b Box) netCommand(ctx context.Context, jail []string) (string, []string, error) {
	pasta, err := netTool("pasta")
	if err != nil {
		return "", nil, err
	}
	nft, err := netTool("nft")
	if err != nil {
		return "", nil, err
	}
	nets, names := b.Scope.Resolve(ctx, b.wildNames(jail)...)
	fwd := "none" // the host's own loopback services: forwarded only when loopback is in scope
	deny := ""
	if b.Rate > 0 { // a dropped SYN is sent again a second later: scanners slow down instead of failing
		deny = fmt.Sprintf("tcp flags & (syn|ack) == syn limit rate over %d/second burst %d packets drop\n", b.Rate, b.Rate)
	}
	for _, p := range b.Scope.Excluded() {
		if p.Addr().IsLoopback() && !slices.ContainsFunc(nets, p.Overlaps) { // in here that is the jail's own, and none of the host's is forwarded
			continue
		}
		deny += fmt.Sprintf("%s daddr %s reject\n", map[bool]string{true: "ip", false: "ip6"}[p.Addr().Is4()], p.Masked())
	}
	if b.Deny > 0 {
		deny += fmt.Sprintf("oif lo tcp dport %d reject\n", b.Deny)
	}
	var r strings.Builder
	r.WriteString("table inet osm { chain out { type filter hook output priority 0; policy drop;\n" +
		"ip daddr 127.0.0.53 reject\n" + // the host's DNS stub isn't in here: fail at once, not after a timeout
		deny + "oif lo accept\n" + // inside the namespace
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept\n")
	for _, p := range nets {
		if p.Contains(netip.MustParseAddr("127.0.0.1")) || p.Contains(netip.IPv6Loopback()) {
			fwd = "auto"
		}
		fmt.Fprintf(&r, "%s daddr %s accept\n", map[bool]string{true: "ip", false: "ip6"}[p.Addr().Is4()], p.Masked())
	}
	for _, p := range b.Back {
		fmt.Fprintf(&r, "ip daddr %s ct direction reply accept\n", p.Masked())
	}
	r.WriteString("reject with icmpx type admin-prohibited\n}\n}")
	hosts, _ := os.ReadFile("/etc/hosts")
	argv := append([]string{"-c", netScript, "netjail", pasta, fwd, nft, string(hosts) + "\n" + names, r.String(), "bwrap",
		"--unshare-user", "--uid", fmt.Sprint(os.Getuid()), "--gid", fmt.Sprint(os.Getgid())}, jail...)
	return "bash", argv, nil
}
