package tools

import (
	"bufio"
	"fmt"
	"html"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

// The model pipes most pages through grep or sed before it reads them, and what it cuts out it never misses. So curl in a
// command also writes its own trace, and osm says what the pages had that the output doesn't show.

const (
	maxHidden = 3       // said for one command
	maxTraces = 200     // read for one command
	maxTrace  = 2 << 20 // of one of them
	traceDir  = "/tmp/.osm-net"
)

// curlFunc: bash's curl. -v and --trace want the trace for themselves.
// shortcut: "xargs curl", "timeout 5 curl" and a script's own requests write none, until a program stands in for curl's file.
// The trace is as long as the download, so one near the jail's 2 GB for a file ends early.
func curlFunc(headers string, trace bool) string {
	plain := "command curl" + headers + ` "$@"; `
	if !trace {
		return "() { " + plain + "}"
	}
	return `() { if [[ " $* " =~ " "(-[a-zA-Z]*v[a-zA-Z]*|--verbose|--trace[a-z-]*)" " ]]; then ` + plain + `else command curl --trace-ascii "` + traceDir + `/$BASHPID.$RANDOM$RANDOM"` + headers + ` "$@"; fi; }`
}

var (
	commentRE   = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	attrRE      = regexp.MustCompile(`(?i)\b(?:href|action|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	barePathRE  = regexp.MustCompile(`(?:^|[\s"'(=])(/\w[\w./~%-]*(?:\?[\w=&%.+-]*)?)`)
	closingRE   = regexp.MustCompile(`^\s*/[\w. #-]*$`) // <!-- /container -->
	inputRE     = regexp.MustCompile(`(?i)<input\s[^>]*>`)
	hiddenRE    = regexp.MustCompile(`(?i)\btype\s*=\s*["']?hidden\b`)
	inputNameRE = regexp.MustCompile(`(?i)\bname\s*=\s*["']?([\w.\[\]-]+)`)
	inputValRE  = regexp.MustCompile(`(?i)\bvalue\s*=\s*(?:"([\w./:+=-]{1,40})"|'([\w./:+=-]{1,40})')`)
	pictureRE   = regexp.MustCompile(`(?i)\.(?:css|map|png|jpe?g|svg|gif|ico|woff2?)$`)
	digitsRE    = regexp.MustCompile(`\d+`)
	traceLineRE = regexp.MustCompile(`^[0-9a-f]{4,}: `)
	connectRE   = regexp.MustCompile(`^== Info: Connected to (\S+) \(.*\) port (\d+)`)
	brokenRE    = regexp.MustCompile(`\.(\s*<|\s{2,})|(<\w+)\.`) // the trace writes a line's end as a dot
)

// got: one answer in a trace.
type got struct {
	at     *url.URL
	server string // what it was connected to: a Host header can name anything
	html   bool
	body   string
}

// key: the same for /order/7 and /order/8, which are one kind of page.
func (g got) key(u *url.URL) string {
	host := u.Host
	if host == g.at.Host {
		host = g.server
	}
	return host + digitsRE.ReplaceAllString(u.RequestURI(), "0")
}

// readTrace reads what curl's --trace-ascii wrote.
func readTrace(r io.Reader) (all []got) {
	in := bufio.NewScanner(r)
	in.Buffer(nil, 1<<16)
	var path, server string
	var body strings.Builder
	part, first := "", false
	end := func() {
		if n := len(all); n > 0 {
			all[n-1].body = brokenRE.ReplaceAllString(body.String(), "$2\n$1")
		}
		body.Reset()
	}
	for in.Scan() {
		l := in.Text()
		p := traceLineRE.FindString(l)
		if p == "" {
			part, _, _ = strings.Cut(l, ",")
			first = true
			if c := connectRE.FindStringSubmatch(l); c != nil {
				server = c[1] + ":" + c[2]
			}
			continue
		}
		l = l[len(p):]
		switch part {
		case "=> Send header":
			if f := strings.Fields(l); first && len(f) == 3 && strings.HasPrefix(f[2], "HTTP/") {
				path = f[1]
			} else if k, v, _ := strings.Cut(l, ": "); strings.EqualFold(k, "host") && path != "" {
				if u, err := url.Parse("http://" + v + path); err == nil {
					end()
					all = append(all, got{at: u, server: server})
				}
				path = ""
			}
		case "<= Recv header":
			if k, v, _ := strings.Cut(strings.ToLower(l), ":"); k == "content-type" && len(all) > 0 {
				all[len(all)-1].html = strings.Contains(v, "text/html")
			}
		case "<= Recv data":
			body.WriteString(l)
		}
		first = false
	}
	end()
	return all
}

// filtered: a remark on addresses in comments, hidden fields and links that a command's pages had and its output doesn't show.
// dir holds curl's traces. The command could write there, so what isn't a plain file is left alone.
func (t *Tools) filtered(dir, command, out string) string {
	files, _ := os.ReadDir(dir)
	var pages []got
	for _, e := range files[:min(len(files), maxTraces)] {
		f, err := os.OpenFile(filepath.Join(dir, e.Name()), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
			pages = append(pages, readTrace(io.LimitReader(f, maxTrace))...)
		}
		f.Close()
	}
	t.sentMu.Lock()
	defer t.sentMu.Unlock()
	if t.shown == nil {
		t.shown = map[string]bool{}
	}
	for _, p := range pages {
		t.shown[p.key(p.at)] = true
	}
	var comments, fields, links []string
	// shows: the output has it, or the model wrote it itself
	shows := func(raw string) bool {
		re := regexp.MustCompile(`(?:^|[\s"'=(>])` + regexp.QuoteMeta(raw) + `(?:$|[\s"')<&])`)
		return re.MatchString(out) || re.MatchString(command)
	}
	add := func(list *[]string, p got, raw, what string) {
		u, err := p.at.Parse(strings.TrimSpace(html.UnescapeString(raw)))
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || pictureRE.MatchString(u.Path) || u.Path == "/" && u.RawQuery == "" ||
			u.Host != p.at.Host && t.Scope.CheckURL(u.String()) != nil {
			return
		}
		k := p.key(u)
		if t.shown[k] {
			return
		}
		t.shown[k] = true
		if shows(raw) || what == "links" && drasticRE.MatchString(u.String()) {
			return
		}
		u.Fragment = ""
		s := u.String()
		if u.Host == p.at.Host {
			s = u.RequestURI()
		}
		*list = append(*list, fmt.Sprintf("%s %s %.200s", p.at.EscapedPath(), what, strings.ReplaceAll(s, " ", "%20")))
	}
	for _, p := range pages {
		if !p.html {
			continue
		}
		for _, c := range commentRE.FindAllStringSubmatch(p.body, -1) {
			for _, a := range attrRE.FindAllStringSubmatch(c[1], -1) {
				add(&comments, p, a[1]+a[2]+a[3], "has a comment with the address")
			}
			if text := attrRE.ReplaceAllString(c[1], ""); !closingRE.MatchString(text) {
				for _, a := range barePathRE.FindAllStringSubmatch(text, -1) {
					add(&comments, p, a[1], "has a comment with the address")
				}
			}
		}
		page := commentRE.ReplaceAllString(p.body, "")
		for _, i := range inputRE.FindAllString(page, -1) {
			n := inputNameRE.FindStringSubmatch(i)
			if n == nil || !hiddenRE.MatchString(i) || t.shown["field "+n[1]] {
				continue
			}
			t.shown["field "+n[1]] = true
			if shows(n[1]) {
				continue
			}
			s := p.at.EscapedPath() + " has a hidden field " + n[1]
			if v := inputValRE.FindStringSubmatch(i); v != nil {
				s += "=" + v[1] + v[2]
			}
			fields = append(fields, s)
		}
		for _, a := range hrefRE.FindAllStringSubmatch(page, -1) {
			add(&links, p, a[1]+a[2]+a[3], "links")
		}
	}
	all := slices.Concat(comments, fields, links)
	if len(all) == 0 {
		return ""
	}
	more := ""
	if len(all) > maxHidden {
		all, more = all[:maxHidden], fmt.Sprintf("; and %d more, read the page whole", len(all)-maxHidden)
	}
	return "\n\n[osm] In the pages this fetched, but not in the output above: " + strings.Join(all, "; ") + more
}
