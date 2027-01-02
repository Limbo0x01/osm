package tools

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Access-control leads: object identifiers osm already saw in collected addresses, and privilege fields in answers.
// Nothing is requested here: the leads tell the model where request_as all / prove_access is worth a step.

const idorMost = 20

var (
	uuidRE     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	idDigitsRE = regexp.MustCompile(`^\d{1,15}$`)
	// a query parameter that names an object: id, user_id, orderId, uid, account, customer…
	idParamRE = regexp.MustCompile(`(?i)^(id|uid|uuid|guid|.*_id|user|account|customer|order|invoice|profile|member|owner)$`)
	// privilege fields in a JSON answer; names only are reported, never values
	roleRE = regexp.MustCompile(`(?i)"(role|roles|is_?admin|admin|is_?staff|staff|superuser|is_?superuser|permissions?|privileges?|account_?type|user_?type|level|tier)"\s*:`)
)

// idorLeads: one line per endpoint pattern that carries an object identifier, deduped, bounded.
// Addresses may be whole URLs or paths. Asset files and bare years are not objects.
func idorLeads(addresses []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(pattern, example string) {
		if !seen[pattern] && len(out) < idorMost {
			seen[pattern] = true
			out = append(out, pattern+"  e.g. "+example)
		}
	}
	for _, raw := range addresses {
		if f := strings.Fields(raw); len(f) > 0 {
			raw = f[0]
		} else {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || assetRE.MatchString(u.Path) {
			continue
		}
		segs := strings.Split(u.Path, "/")
		for i, s := range segs {
			if uuidRE.MatchString(s) || idDigitsRE.MatchString(s) && !isYear(s) {
				pat := slices.Clone(segs)
				pat[i] = "{id}"
				add(u.Host+strings.Join(pat, "/"), u.Host+u.Path)
				break
			}
		}
		for name, vals := range u.Query() {
			if len(vals) > 0 && vals[0] != "" && (idParamRE.MatchString(name) || strings.HasSuffix(name, "Id")) {
				add(u.Host+u.Path+"?"+name+"={id}", u.Host+u.Path+"?"+name+"="+vals[0])
			}
		}
	}
	slices.Sort(out)
	return out
}

func isYear(s string) bool {
	return len(s) == 4 && s >= "1900" && s <= "2099"
}

// roleFields: privilege field names in a JSON answer, each once, sorted. Values stay out.
func roleFields(body string) []string {
	var out []string
	for _, m := range roleRE.FindAllStringSubmatch(body, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	slices.Sort(out)
	return out
}

// bodyIDFields: id-like fields in a JSON or form-encoded request body, as dotted paths.
// Values are never returned. Nested objects and arrays are walked, bounded.
func bodyIDFields(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" || len(body) > 64<<10 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if !seen[path] && len(out) < idorMost {
			seen[path] = true
			out = append(out, path)
		}
	}
	idKey := func(k string) bool { return idParamRE.MatchString(k) || strings.HasSuffix(k, "Id") }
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
					switch val.(type) {
					case map[string]any, []any:
						walk(path, val, depth+1)
					default:
						if idKey(k) && val != nil && val != "" && val != false {
							add(path)
						}
					}
				}
			case []any:
				for _, e := range n {
					walk(prefix+"[]", e, depth+1)
				}
			}
		}
		walk("", v, 0)
	} else if q, err := url.ParseQuery(body); err == nil && strings.Contains(body, "=") {
		for k, vals := range q {
			if idKey(k) && len(vals) > 0 && vals[0] != "" {
				add(k)
			}
		}
	}
	slices.Sort(out)
	return out
}

// bodyLeads: one line per id-like body field, endpoint + field, no values.
func bodyLeads(method, rawURL, body string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	endpoint := u.Host + u.Path
	var out []string
	for _, f := range bodyIDFields(body) {
		out = append(out, method+" "+endpoint+"  body field "+f+"={id}")
	}
	return out
}

// formLeads: id-like field names in a crawled form (names only; nothing was submitted).
func formLeads(method, action string, fields []string) []string {
	u, err := url.Parse(action)
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range fields {
		if idParamRE.MatchString(f) || strings.HasSuffix(f, "Id") {
			out = append(out, method+" "+u.Host+u.Path+"  form field "+f+"={id}")
		}
	}
	return out
}

// accessLeads is the note appended to crawl/sweep output, "" when there is nothing to say.
func accessLeads(addresses []string, bodies ...string) string {
	return accessLeadsExtra(addresses, nil, bodies...)
}

func accessLeadsExtra(addresses, extra []string, bodies ...string) string {
	for _, b := range bodies { // identifiers named in answers count too
		addresses = append(addresses, pathRE.FindAllString(b, -1)...)
	}
	leads := append(idorLeads(addresses), minedLeads(addresses, bodies)...)
	leads = append(leads, extra...)
	slices.Sort(leads)
	leads = slices.Compact(leads)
	if len(leads) > idorMost {
		leads = leads[:idorMost]
	}
	var fields []string
	for _, b := range bodies {
		for _, f := range roleFields(b) {
			if !slices.Contains(fields, f) {
				fields = append(fields, f)
			}
		}
	}
	if len(leads) == 0 && len(fields) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[osm] Access-control leads (leads, not findings):")
	if len(leads) > 0 {
		b.WriteString("\nAddresses and request bodies that carry an object id; test them as every account (request_as all) and prove with prove_access:\n" + strings.Join(leads, "\n"))
	}
	if len(fields) > 0 {
		b.WriteString("\nAnswers carry privilege fields (" + strings.Join(fields, ", ") + "): compare them across accounts, and check who may change them.")
	}
	return b.String()
}
