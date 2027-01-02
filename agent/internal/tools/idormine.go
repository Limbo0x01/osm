package tools

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// Producer-consumer IDOR mining: an identifier an answer produced, later
// consumed as an object id in a collected address. Stronger than a bare
// number in a path, because the server itself handed the id out. Values are
// matched in memory only and never shown; nothing extra is requested.

// producedIDs: id-like field values in JSON answers, value -> field path.
func producedIDs(bodies []string) map[string]string {
	out := map[string]string{}
	idKey := func(k string) bool { return idParamRE.MatchString(k) || strings.HasSuffix(k, "Id") }
	for _, body := range bodies {
		body = strings.TrimSpace(body)
		if body == "" || len(body) > 256<<10 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader([]byte(body)))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) != nil {
			continue
		}
		var walk func(prefix string, v any, depth int)
		walk = func(prefix string, v any, depth int) {
			if depth > 6 || len(out) >= 500 {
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
						if idKey(k) {
							if s := minedID(val); s != "" {
								if old, ok := out[s]; !ok || path < old { // maps have no order; the lead must
									out[s] = path
								}
							}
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
	}
	return out
}

// minedID: a value that can only be an object's id. A flag, a name or a small number also stands in addresses that have nothing to do with it.
func minedID(v any) string {
	switch x := v.(type) {
	case json.Number:
		if s := x.String(); len(s) >= 3 && idDigitsRE.MatchString(s) && !isYear(s) {
			return s
		}
	case string:
		if len(x) >= 3 && strings.ContainsAny(x, "0123456789") && !isYear(x) {
			return x
		}
	}
	return ""
}

// minedLeads: endpoint patterns whose id segment or id parameter value was
// produced by an answer. Pattern and producing field only, never the value.
func minedLeads(addresses []string, bodies []string) []string {
	produced := producedIDs(bodies)
	if len(produced) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(lead string) {
		if !seen[lead] && len(out) < idorMost {
			seen[lead] = true
			out = append(out, lead)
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
			if field, ok := produced[s]; ok {
				pat := *u
				segs[i] = "1" // any id: the pattern folds them all
				pat.Path = strings.Join(segs, "/")
				add(coveragePattern(&pat) + "  id produced by an answer (" + field + ")")
				break
			}
		}
		for name, vals := range u.Query() {
			if len(vals) > 0 {
				if field, ok := produced[vals[0]]; ok && (idParamRE.MatchString(name) || strings.HasSuffix(name, "Id")) {
					add(coveragePattern(u) + "?" + name + "={id}  id produced by an answer (" + field + ")")
				}
			}
		}
	}
	slices.Sort(out)
	return out
}
