package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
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
							if s := fmt.Sprint(val); len(s) >= 2 && !isYear(s) {
								if _, ok := out[s]; !ok {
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
				pat := slices.Clone(segs)
				pat[i] = "{id}"
				add(u.Host + strings.Join(pat, "/") + "  id produced by an answer (" + field + ")")
				break
			}
		}
		for name, vals := range u.Query() {
			if len(vals) > 0 {
				if field, ok := produced[vals[0]]; ok && (idParamRE.MatchString(name) || strings.HasSuffix(name, "Id")) {
					add(u.Host + u.Path + "?" + name + "={id}  id produced by an answer (" + field + ")")
				}
			}
		}
	}
	slices.Sort(out)
	return out
}
