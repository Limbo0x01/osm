// Package report writes what osm proved as a bug report: Markdown to send, JSON, or SARIF 2.1 for other tools. All of it
// comes from the engine's log, none from the model.
package report

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"osm/internal/blackboard"
)

// Finding is one bug. Several proofs of it (alice reads bob's, bob reads alice's, ids 2 and 3) are one finding.
type Finding struct {
	Title    string   `json:"title"`
	Kind     string   `json:"kind"`
	CWE      string   `json:"cwe"`
	Severity string   `json:"severity"` // from CVSS, a starting point
	Score    string   `json:"cvss_score"`
	Vector   string   `json:"cvss_vector"`
	Where    string   `json:"where"` // method and address, ids as {id}
	URLs     []string `json:"urls"`
	Steps    []string `json:"steps"`
	Impact   string   `json:"impact"`
	Fix      string   `json:"fix"`
	Claims   []string `json:"claims"`
	Proof    string   `json:"proof"` // the call in state.json that proved it
	Evidence string   `json:"evidence"`
}

// kind: what is the same for every bug of its sort. re names who, whose, field, method, url.
type kind struct {
	id, cwe, score, vector string
	re                     *regexp.Regexp
	title, impact, fix     string
	steps                  []string
}

const ownerCheck = "On the server, compare the object's owner with the logged-in user before answering, for every method on this address, and answer 404 or 403 otherwise. Ids that are hard to guess are no replacement."

var kinds = []kind{
	{"idor-read", "CWE-639", "6.5", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		regexp.MustCompile(`^IDOR: (?P<who>\S+) can read (?P<whose>\S+)'s private data at (?P<method>GET) (?P<url>\S+)`),
		"IDOR: any logged-in user can read another user's private data at $where",
		"Any user with an ordinary account can read other users' private data by asking for their objects.", ownerCheck,
		[]string{"Log in as two ordinary users, $who and $whose.", "As $who, request an address that belongs to $whose:\n\n   curl -i -H '<$who's login header>' '$url'", "The answer holds $whose's private data. Without a login the same request doesn't."}},
	{"missing-login-read", "CWE-306", "7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		regexp.MustCompile(`^Missing login check: anyone can read (?P<whose>\S+)'s private data at (?P<method>GET) (?P<url>\S+)`),
		"Missing login check: anyone can read users' private data at $where",
		"Anyone on the internet, without an account, can read users' private data.", "Require a login on this address, and then: " + ownerCheck,
		[]string{"Without any login, request:\n\n   curl -i '$url'", "The answer holds $whose's private data."}},
	{"idor-write", "CWE-639", "6.5", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		regexp.MustCompile(`^IDOR: (?P<who>\S+) can change (?P<whose>\S+)'s (?P<field>\S+) with (?P<method>\S+) (?P<url>[^\s]+?)\.?(?:\s|$)`),
		"IDOR: any logged-in user can change another user's data with $where",
		"Any user with an ordinary account can change other users' data. osm changed one harmless field ($field); the other fields of this request may be open too.", ownerCheck,
		[]string{"Log in as two ordinary users, $who and $whose.", "As $who, send this with a new value in place of {{osm}}:\n\n   $request", "As $whose, look at the object: $field has the new value."}},
	{"missing-login-write", "CWE-306", "7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
		regexp.MustCompile(`^Missing login check: anyone can change (?P<whose>\S+)'s (?P<field>\S+) with (?P<method>\S+) (?P<url>[^\s]+?)\.?(?:\s|$)`),
		"Missing login check: anyone can change users' data with $where",
		"Anyone on the internet, without an account, can change users' data. osm changed one harmless field ($field).", "Require a login on this address, and then: " + ownerCheck,
		[]string{"Without any login, send this with a new value in place of {{osm}}:\n\n   $request", "As $whose, look at the object: $field has the new value."}},
	{"xss-reflected", "CWE-79", "6.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		regexp.MustCompile(`^XSS: .* opens (?P<method>GET) (?P<url>\S+)`),
		"Reflected XSS at $where",
		"Someone who opens a prepared link runs the attacker's script on this site: it can read the page and act as that user.", "Escape the value for the place it is put in (HTML, attribute, script, URL). Add a Content-Security-Policy without unsafe-inline as a second line.",
		[]string{"Open this in a browser, with a script such as alert(document.domain) in place of %7B%7Bosm%7D%7D or {{osm}}:\n\n   $url", "The script runs on the site's own origin."}},
	{"xss-stored", "CWE-79", "5.4", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
		regexp.MustCompile(`^Stored XSS: a script (?P<who>\S+) puts in (?P<method>\S+) (?P<url>\S+) runs for (?P<whose>\S+) at GET (?P<view>\S+)`),
		"Stored XSS through $where",
		"A script that one user stores runs for others who open the page: it can read what they see and act as them.", "Escape the stored value for the place it is shown in (HTML, attribute, script, URL). Add a Content-Security-Policy without unsafe-inline as a second line.",
		[]string{"As $who, send this with a script such as alert(document.domain) in place of {{osm}}:\n\n   $request", "As $whose, open $view in a browser: the script runs on the site's own origin."}},
	{"sql-injection", "CWE-89", "8.6", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
		regexp.MustCompile(`^SQL injection: (?P<who>\S+) can put .* with (?P<method>\S+) (?P<url>\S+)`),
		"SQL injection in $where",
		"An attacker can add to the database's query, which usually means reading everything this app's database user can read. osm only compared numbers; it read and changed no data.", "Use prepared statements with bound parameters. For names of columns and sort orders, which can't be bound, use a fixed list.",
		[]string{"As $who, send this twice, with the two payloads named under Evidence (one true, one false condition, or a delay) in place of {{osm}}:\n\n   $request", "The answers differ as the database decides."}},
	{"command-execution", "CWE-78", "9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		regexp.MustCompile(`^Command execution: (?P<who>\S+) can run .* with (?P<method>\S+) (?P<url>\S+)`),
		"Command execution on the server through $where",
		"An attacker runs commands on the server as the app's user. osm only had it multiply two numbers or wait.", "Call the program directly with a list of arguments, without a shell, and accept only the characters the value needs.",
		[]string{"As $who, send this with the payload under Evidence in place of {{osm}}:\n\n   $request", "The answer holds the product of the two numbers, or comes as late as the payload says."}},
	{"file-read", "CWE-22", "7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		regexp.MustCompile(`^File reading: (?P<who>\S+) can read .* with (?P<method>\S+) (?P<url>\S+)`),
		"Reading any file of the server through $where",
		"An attacker reads files outside the intended folder, as far as the app's user may: source code, settings and keys. osm read only a file every system has.", "Look the name up in a fixed list, or resolve the full path and refuse what isn't inside the intended folder.",
		[]string{"As $who, send this with the path under Evidence in place of {{osm}}:\n\n   $request", "The answer holds that file."}},
	{"server-side-request", "CWE-918", "5.0", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N",
		regexp.MustCompile(`^Server-side request: (?P<who>\S+) makes the target's server fetch an address of their choice with (?P<method>\S+) (?P<url>\S+)`),
		"Server-side request forgery (SSRF) with $where",
		"The server sends requests to any address a user names. What that gives depends on what this server can reach, such as internal services or cloud metadata; osm didn't try those.", "Fetch only from an allowlist of hosts. Resolve the name once, refuse private, loopback and link-local addresses, and don't follow redirects to them.",
		[]string{"Start a listener the target can reach.", "As $who, send this with the listener's address in place of {{osm}}:\n\n   $request", "The listener gets a request from the target's server."}},
}

// loggedIn: the score of a kind when it takes an account.
var loggedIn = map[string]string{"sql-injection": "7.6", "command-execution": "8.8", "file-read": "6.5"}

var (
	idRE  = regexp.MustCompile(`/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-f]{24})(/|$|\?)`)
	argRE = regexp.MustCompile(`=(\d+)(&|$)`)
)

// shape: the address without its host, ids as {id}.
func shape(raw string) string {
	if _, rest, ok := strings.Cut(raw, "://"); ok {
		_, path, _ := strings.Cut(rest, "/")
		raw = "/" + path
	}
	for i := 0; i < 2; i++ { // twice: ids side by side share a slash
		raw = idRE.ReplaceAllString(raw, "/{id}$2")
	}
	return argRE.ReplaceAllString(raw, "={id}$2")
}

func severity(score string) string {
	switch {
	case score >= "9.0":
		return "critical"
	case score >= "7.0":
		return "high"
	case score >= "4.0":
		return "medium"
	}
	return "low"
}

// From gives the run's proven bugs, the worst first. Flags and other claims without a request aren't bug reports.
func From(st *blackboard.State) []Finding {
	execs := map[string]blackboard.Exec{}
	for _, e := range st.Execs {
		execs[e.ID] = e
	}
	var out []Finding
	for _, v := range st.Findings {
		if !v.OK {
			continue
		}
		for _, k := range kinds {
			m := k.re.FindStringSubmatch(v.Claim)
			if m == nil {
				continue
			}
			val := map[string]string{}
			for i, n := range k.re.SubexpNames() {
				val[n] = m[i]
			}
			where := val["method"] + " " + shape(val["url"])
			if i := slices.IndexFunc(out, func(f Finding) bool { return f.Kind == k.id && f.Where == where }); i >= 0 {
				out[i].Claims = append(out[i].Claims, v.Claim)
				if !slices.Contains(out[i].URLs, val["url"]) {
					out[i].URLs = append(out[i].URLs, val["url"])
				}
				break
			}
			if s := loggedIn[k.id]; s != "" && val["who"] != "anonymous" {
				k.score, k.vector = s, strings.Replace(k.vector, "PR:N", "PR:L", 1)
			}
			e := execs[v.ExecID]
			r := strings.NewReplacer("$whose", val["whose"], "$who", val["who"], "$where", where, "$url", val["url"], "$view", val["view"],
				"$field", val["field"], "$request", request(val, e.Input))
			f := Finding{Title: r.Replace(k.title), Kind: k.id, CWE: k.cwe, Severity: severity(k.score), Score: k.score, Vector: k.vector, Where: where,
				URLs: []string{val["url"]}, Impact: r.Replace(k.impact), Fix: k.fix, Claims: []string{v.Claim}, Proof: v.ExecID, Evidence: proofOf(e.Out, v.Claim)}
			for _, s := range k.steps {
				f.Steps = append(f.Steps, r.Replace(s))
			}
			out = append(out, f)
			break
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return strings.Compare(b.Score, a.Score) })
	return out
}

// request: the call that showed the bug as a curl command, with a placeholder for the login.
func request(val map[string]string, input string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	c := "curl -i -X " + val["method"]
	if who := val["who"]; who != "" && who != "anonymous" {
		c += " -H '<" + who + "'s login header>'"
	}
	_, body, _ := strings.Cut(input, "\n")
	body, _, _ = strings.Cut("\n"+body, "\n\nThis ") // the note for the user's approval
	if body = strings.TrimSpace(body); body != "" {
		if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
			c += " -H 'Content-Type: application/json'"
		} else if strings.HasPrefix(body, "<") {
			c += " -H 'Content-Type: application/xml'"
		}
		c += " --data-raw " + q(body)
	}
	return c + " " + q(val["url"])
}

// proofOf: the part of a call's output that proves claim; one call may hold several proofs.
func proofOf(out, claim string) string {
	_, rest, ok := strings.Cut(out, "PROVEN: "+claim+"\n")
	if !ok {
		return strings.TrimSpace(out)
	}
	for _, end := range []string{"\n[osm] ", "\nPROVEN: "} {
		rest, _, _ = strings.Cut(rest, end)
	}
	return strings.TrimSpace(rest)
}

// Write renders findings in the format file's extension names: .json, .sarif, or else Markdown.
func Write(file string, fs []Finding, version string) ([]byte, error) {
	switch strings.ToLower(filepath.Ext(file)) {
	case ".json":
		return json.MarshalIndent(fs, "", "  ")
	case ".sarif":
		return sarif(fs, version)
	}
	return []byte(markdown(fs)), nil
}

func markdown(fs []Finding) string {
	var b strings.Builder
	for i, f := range fs {
		if i > 0 {
			b.WriteString("\n---\n\n")
		}
		fmt.Fprintf(&b, "# %s\n\n**Severity:** %s (CVSS %s, `%s`; a starting point, adjust it to what the data is worth)  \n**Weakness:** %s\n\n**Affected:**\n",
			f.Title, f.Severity, f.Score, f.Vector, f.CWE)
		for _, u := range f.URLs {
			fmt.Fprintf(&b, "- `%s`\n", u)
		}
		b.WriteString("\n## Steps to reproduce\n\n")
		for n, s := range f.Steps {
			fmt.Fprintf(&b, "%d. %s\n", n+1, s)
		}
		fence := "```"
		for strings.Contains(f.Evidence, fence) {
			fence += "`"
		}
		fmt.Fprintf(&b, "\n## Evidence\n\n%s\n%s\n%s\n\n## Impact\n\n%s\n\n## Fix\n\n%s\n", fence, f.Evidence, fence, f.Impact, f.Fix)
	}
	return b.String()
}

type obj = map[string]any

func sarif(fs []Finding, version string) ([]byte, error) {
	rules, results := []obj{}, []obj{}
	for _, f := range fs {
		if !slices.ContainsFunc(rules, func(r obj) bool { return r["id"] == f.Kind }) {
			rules = append(rules, obj{"id": f.Kind, "shortDescription": obj{"text": strings.ReplaceAll(f.Kind, "-", " ")}, "help": obj{"text": f.Fix},
				"properties": obj{"security-severity": f.Score, "tags": []string{"security", "external/cwe/" + strings.ToLower(f.CWE)}}})
		}
		var at []obj
		for _, u := range f.URLs {
			at = append(at, obj{"physicalLocation": obj{"artifactLocation": obj{"uri": u}}})
		}
		results = append(results, obj{"ruleId": f.Kind, "level": map[bool]string{true: "error", false: "warning"}[f.Score >= "7.0"],
			"message": obj{"text": f.Title + "\n\n" + strings.Join(f.Steps, "\n") + "\n\n" + f.Impact}, "locations": at,
			"partialFingerprints": obj{"osm/v1": f.Kind + " " + f.Where}, "properties": obj{"proof": f.Proof, "evidence": f.Evidence}})
	}
	return json.MarshalIndent(obj{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": []obj{{
		"tool": obj{"driver": obj{"name": "osm", "version": version, "informationUri": "https://github.com/Limbo0x01/osm", "rules": rules}}, "results": results}}}, "", "  ")
}
