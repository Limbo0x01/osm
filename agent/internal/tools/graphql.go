package tools

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// GraphQL leads from what osm already collected: endpoints, operation bodies,
// introspection hints in answers and scripts. Nothing extra is requested and
// no query, variable or token value is shown, only names and shapes.

var (
	gqlPathRE   = regexp.MustCompile(`(?i)(^|/)(graphql|graphiql|gql)([./]|$)|graphql\.(php|aspx|jsp)`)
	gqlOpRE     = regexp.MustCompile(`(?i)\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	gqlAnonRE   = regexp.MustCompile(`(?s)^\s*(query|mutation|subscription)?\s*(\([^)]*\))?\s*\{`)
	gqlFieldRE  = regexp.MustCompile(`(?m)(?:^|[{,])\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*:\s*)?([A-Za-z_][A-Za-z0-9_]*)`)
	gqlScriptRE = regexp.MustCompile("(?i)(gql\\s*`|graphql\\s*\\(|ApolloClient|createHttpLink|urql|relay-runtime)")
	gqlAddrRE   = regexp.MustCompile(`(?i)["'` + "`" + `]([^"'` + "`" + `\s]{0,200}?(?:graphql|graphiql|/gql\b)[^"'` + "`" + `\s]{0,100}?)["'` + "`" + `]`)
)

func gqlCleanAddr(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Path == "" {
		return ""
	}
	host := u.Host
	if host == "" {
		host = "{host}"
	}
	out := host + u.Path
	if u.RawQuery != "" {
		keys := []string{}
		for k := range u.Query() {
			keys = append(keys, k+"={"+k+"}")
		}
		sort.Strings(keys)
		out += "?" + strings.Join(keys, "&")
	}
	return out
}

// gqlOperation names an operation from its document: kind, operation name and
// top field names only, never argument or variable values.
func gqlOperation(doc string) string {
	doc = strings.TrimSpace(doc)
	if len(doc) > 4096 {
		doc = doc[:4096]
	}
	kind, name := "", ""
	if m := gqlOpRE.FindStringSubmatch(doc); m != nil {
		kind, name = strings.ToLower(m[1]), m[2]
	} else if m := gqlAnonRE.FindStringSubmatch(doc); m != nil {
		kind = strings.ToLower(m[1])
		if kind == "" {
			kind = "query"
		}
	} else {
		return ""
	}
	// fields in the first selection set, names only
	fields := []string{}
	if i := strings.Index(doc, "{"); i >= 0 {
		depth := 0
		for _, line := range strings.Split(doc[i:], "\n") {
			if depth == 1 {
				for _, m := range gqlFieldRE.FindAllStringSubmatch(line, -1) {
					f := m[1]
					if f != kind && f != name && len(fields) < 6 {
						dup := false
						for _, x := range fields {
							dup = dup || x == f
						}
						if !dup {
							fields = append(fields, f)
						}
					}
				}
			}
			depth += strings.Count(line, "{") - strings.Count(line, "}")
			if depth <= 0 {
				break
			}
		}
	}
	out := kind
	if name != "" {
		out += " " + name
	}
	if len(fields) > 0 {
		out += " fields " + strings.Join(fields, ",")
	}
	return out
}

func gqlBodyLeads(method, rawURL, body string) []string {
	body = strings.TrimSpace(body)
	if body == "" || len(body) > 65536 {
		return nil
	}
	where := strings.ToUpper(method) + " " + gqlCleanAddr(rawURL)
	var leads []string
	one := func(v map[string]any, batch bool) {
		q, _ := v["query"].(string)
		opName, _ := v["operationName"].(string)
		if q == "" && opName == "" {
			return
		}
		lead := where + "  GraphQL body"
		if batch {
			lead += " (batched)"
		}
		if op := gqlOperation(q); op != "" {
			lead += ": " + op
		}
		if opName != "" {
			lead += " operationName=" + opName
		}
		if vars, ok := v["variables"].(map[string]any); ok && len(vars) > 0 {
			keys := []string{}
			for k := range vars {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if len(keys) > 8 {
				keys = keys[:8]
			}
			lead += " variables " + strings.Join(keys, ",")
		}
		if _, ok := v["extensions"]; ok {
			lead += " extensions"
		}
		leads = append(leads, lead)
	}
	var v any
	if json.Unmarshal([]byte(body), &v) == nil {
		switch t := v.(type) {
		case map[string]any:
			one(t, false)
		case []any: // batching: several operations in one request
			n := 0
			for _, e := range t {
				if m, ok := e.(map[string]any); ok {
					before := len(leads)
					one(m, true)
					if len(leads) > before {
						n++
					}
				}
			}
			if n > 1 {
				leads = append(leads, where+"  GraphQL batching: operations in one request")
			}
		}
		return leads
	}
	if vals, err := url.ParseQuery(body); err == nil && (vals.Has("query") || vals.Has("operationName")) {
		lead := where + "  GraphQL form body"
		if op := gqlOperation(vals.Get("query")); op != "" {
			lead += ": " + op
		}
		if vals.Has("operationName") {
			lead += " operationName"
		}
		leads = append(leads, lead)
	}
	return leads
}

func gqlAnswerLeads(rawURL, answer string) []string {
	if len(answer) > 262144 {
		answer = answer[:262144]
	}
	where := gqlCleanAddr(rawURL)
	var leads []string
	low := strings.ToLower(answer)
	switch {
	case strings.Contains(answer, "__schema") || strings.Contains(answer, "__type"):
		leads = append(leads, where+"  answer carries introspection (__schema/__type)")
	case strings.Contains(answer, "__typename"):
		leads = append(leads, where+"  answer carries __typename")
	}
	for _, hint := range []string{"must provide query string", "must have a selection of subfields", "cannot query field", "did you mean", "graphql validation", "persistedquery"} {
		if strings.Contains(low, hint) {
			leads = append(leads, where+"  GraphQL error hint in answer ("+hint+")")
			break
		}
	}
	if strings.Contains(answer, `"extensions"`) && (strings.Contains(low, "tracing") || strings.Contains(low, "apollo")) {
		leads = append(leads, where+"  GraphQL extensions/tracing in answer")
	}
	return leads
}

func gqlScriptLeads(text string) []string {
	if len(text) > 262144 {
		text = text[:262144]
	}
	var leads []string
	for _, m := range gqlAddrRE.FindAllStringSubmatch(text, -1) {
		if a := gqlCleanAddr(m[1]); a != "" {
			leads = append(leads, a+"  GraphQL endpoint in script")
		}
	}
	if gqlScriptRE.MatchString(text) {
		leads = append(leads, "GraphQL client/operation in script (gql/Apollo/urql/Relay)")
	}
	if m := gqlOpRE.FindStringSubmatch(text); m != nil {
		leads = append(leads, "operation in script: "+strings.ToLower(m[1])+" "+m[2])
	}
	return leads
}

func graphqlLeads(addresses []string, texts ...string) []string {
	seen := map[string]bool{}
	var leads []string
	add := func(l string) {
		if l != "" && !seen[l] {
			seen[l] = true
			leads = append(leads, l)
		}
	}
	for _, raw := range addresses {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		if gqlPathRE.MatchString(u.Path) {
			add(gqlCleanAddr(raw) + "  GraphQL endpoint")
		}
		q := u.Query()
		if q.Has("query") || q.Has("operationName") || q.Has("extensions") {
			lead := gqlCleanAddr(raw) + "  GraphQL parameters"
			if op := gqlOperation(q.Get("query")); op != "" {
				lead += ": " + op
			}
			add(lead)
		}
	}
	for _, t := range texts {
		for _, l := range gqlScriptLeads(t) {
			add(l)
		}
	}
	sort.Strings(leads)
	if len(leads) > 12 {
		leads = leads[:12]
	}
	return leads
}

func graphqlNote(leads []string) string {
	if len(leads) == 0 {
		return ""
	}
	seen := map[string]bool{}
	out := leads[:0]
	for _, l := range leads {
		if l != "" && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	leads = out
	sort.Strings(leads)
	if len(leads) > 12 {
		leads = leads[:12]
	}
	return "\n\n[osm] GraphQL leads (leads, not findings; load \"graphql\", prove only with accounts you own, check introspection, field/mutation authz and batching limits):\n- " + strings.Join(leads, "\n- ")
}

// graphqlFromRequest: leads from one request and its answer, values stripped.
func graphqlFromRequest(method, rawURL, body, answer string) string {
	leads := graphqlLeads([]string{rawURL})
	leads = append(leads, gqlBodyLeads(method, rawURL, body)...)
	leads = append(leads, gqlAnswerLeads(rawURL, answer)...)
	// dedupe
	seen := map[string]bool{}
	out := leads[:0]
	for _, l := range leads {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return graphqlNote(out)
}
