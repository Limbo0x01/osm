package tools

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Mass-assignment and excessive-data leads, from traffic osm already collected.
// Nothing is requested here and no values are ever shown, only field names:
//   - a write whose body edits an object (profile, settings, order…) may also
//     accept fields the form never offered (role, verified, balance…);
//   - an answer carrying sensitive fields (password hashes, tokens, salary…)
//     may be giving every caller more than the page shows.

const massMost = 12

var (
	// sensitive field names in a JSON answer; names only are reported
	sensitiveRE = regexp.MustCompile(`(?i)"(password|passwd|password_?hash|pwd_?hash|secret|client_?secret|api_?key|access_?token|refresh_?token|session_?token|auth_?token|reset_?token|private_?key|encryption_?key|ssn|national_?id|tax_?id|passport(_?number)?|salary|bank_?account|iban|credit_?card|card_?number|cvv|otp|cost_?price|wholesale_?price|internal_?notes?|date_?of_?birth|dob)"\s*:`)
	// an endpoint that edits an object a caller owns
	objectWriteRE = regexp.MustCompile(`(?i)/(profile|settings?|account|users?|me|members?|customers?|orders?|carts?|checkout|register|signup|sign-up|update|edit)(/|$|\?)`)
	// a login answers with these tokens by design
	loginAnswerRE = regexp.MustCompile(`(?i)"access_?token"\s*:`)
	loginTokenRE  = regexp.MustCompile(`(?i)^(access|refresh|session|auth)_?token$`)
	// ordinary fields an object edit carries
	benignFieldRE = regexp.MustCompile(`(?i)^(name|first_?name|last_?name|full_?name|display_?name|email|phone|mobile|address|city|country|bio|avatar|username|title|description|quantity|qty|note|comment)$`)
)

// fields worth trying to add to a write body, when the body does not carry them yet
var massTryFields = []string{"role", "isAdmin", "account_type", "verified", "balance", "credits", "discount", "price", "owner_id"}

// sensitiveFields: sensitive field names in a JSON answer, each once, sorted.
func sensitiveFields(body string) []string {
	var out []string
	login := loginAnswerRE.MatchString(body)
	for _, m := range sensitiveRE.FindAllStringSubmatch(body, -1) {
		if login && loginTokenRE.MatchString(m[1]) {
			continue
		}
		if !slices.Contains(out, m[1]) && len(out) < massMost {
			out = append(out, m[1])
		}
	}
	slices.Sort(out)
	return out
}

// bodyFieldNames: every field name in a JSON or form-encoded body, dotted for
// nested objects. Values are never returned.
func bodyFieldNames(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" || len(body) > 64<<10 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if !seen[path] && len(out) < 64 {
			seen[path] = true
			out = append(out, path)
		}
	}
	if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
		dec := json.NewDecoder(bytes.NewReader([]byte(body)))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) != nil {
			return nil
		}
		var walk func(prefix string, v any, depth int)
		walk = func(prefix string, v any, depth int) {
			if depth > 6 {
				return
			}
			switch n := v.(type) {
			case map[string]any:
				for k, val := range n {
					path := k
					if prefix != "" {
						path = prefix + "." + k
					}
					add(path)
					walk(path, val, depth+1)
				}
			case []any:
				for _, e := range n {
					walk(prefix, e, depth+1)
				}
			}
		}
		walk("", v, 0)
	} else if q, err := url.ParseQuery(body); err == nil && strings.Contains(body, "=") {
		for k := range q {
			add(k)
		}
	}
	slices.Sort(out)
	return out
}

// massAssignLead: one line when a write edits an object and the fields worth
// adding are not already in the body. "" when there is nothing to suggest.
func massAssignLead(method, rawURL, body string) string {
	return massAssignLeadFields(method, rawURL, bodyFieldNames(body))
}

// massAssignFormLead: the same for a crawled form (names only; nothing submitted).
func massAssignFormLead(method, action string, fields []string) string {
	names := make([]string, len(fields))
	for i, f := range fields { // "ref(hidden)"
		names[i], _, _ = strings.Cut(f, "(")
	}
	return massAssignLeadFields(method, action, names)
}

func massAssignLeadFields(method, rawURL string, fields []string) string {
	method = strings.ToUpper(method)
	if method != "POST" && method != "PUT" && method != "PATCH" {
		return ""
	}
	if len(fields) == 0 {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	for _, w := range pathWords(u.Path) {
		if w == "search" || w == "filter" || w == "query" || w == "login" {
			return "" // reads, though sent as a write
		}
	}
	benign := false
	present := map[string]bool{}
	for _, f := range fields {
		leaf := f
		if i := strings.LastIndex(f, "."); i >= 0 {
			leaf = f[i+1:]
		}
		present[strings.ToLower(leaf)] = true
		if benignFieldRE.MatchString(leaf) {
			benign = true
		}
	}
	if !benign && !objectWriteRE.MatchString(u.Path) {
		return ""
	}
	var try []string
	for _, f := range massTryFields {
		if !present[strings.ToLower(f)] {
			try = append(try, f)
		}
	}
	if len(try) == 0 {
		return ""
	}
	return method + " " + u.Host + u.Path + "  body fields " + strings.Join(fields, ",") +
		"; try adding " + strings.Join(try, ",") + " on your own account only and read the object back"
}

// massAssignNote is the note appended to sweep/request output, "" when quiet.
func massAssignNote(leads []string, answerBodies ...string) string {
	slices.Sort(leads)
	leads = slices.Compact(leads)
	if len(leads) > massMost {
		leads = leads[:massMost]
	}
	var sensitive []string
	for _, b := range answerBodies {
		for _, f := range sensitiveFields(b) {
			if !slices.Contains(sensitive, f) {
				sensitive = append(sensitive, f)
			}
		}
	}
	slices.Sort(sensitive)
	if len(leads) == 0 && len(sensitive) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[osm] Mass-assignment / excessive-data leads (leads, not findings):")
	if len(leads) > 0 {
		b.WriteString("\nWrites that edit an object; a server that binds the whole body may accept fields the form never offered:\n" + strings.Join(leads, "\n"))
	}
	if len(sensitive) > 0 {
		b.WriteString("\nAnswers carry sensitive fields (" + strings.Join(sensitive, ", ") + "): check who else can read them, and whether the page needs them at all.")
	}
	return b.String()
}
