package tools

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"
)

// JWT leads from data osm already collected: no extra requests, and a token's value is never shown —
// only where it sat, its alg, claim names and the shapes worth testing with your own accounts.

var jwtCandidateRE = regexp.MustCompile(`eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*`)

type jwtSource struct{ where, text string }

func jwtNote(sources ...jwtSource) string {
	leads := jwtLeads(sources...)
	if len(leads) == 0 {
		return ""
	}
	return "\n\n[osm] JWT leads (leads, not findings; load \"jwt\", prove only with your own accounts' tokens):\n- " +
		strings.Join(leads, "\n- ")
}

func jwtLeads(sources ...jwtSource) []string {
	seen := map[string]bool{}
	var leads []string
	add := func(s string) {
		if s != "" && !seen[s] && len(leads) < 12 {
			seen[s] = true
			leads = append(leads, s)
		}
	}
	for _, src := range sources {
		text := src.text
		if len(text) > 256<<10 {
			text = text[:256<<10]
		}
		for _, tok := range jwtCandidateRE.FindAllString(text, 40) {
			add(jwtDescribe(src.where, tok))
		}
		// a JWT set as a cookie without the flags that keep it out of scripts / off plain HTTP / cross-site
		for _, line := range strings.Split(text, "\n") {
			l := strings.TrimSpace(line)
			if !strings.HasPrefix(strings.ToLower(l), "set-cookie:") || !jwtCandidateRE.MatchString(l) {
				continue
			}
			name := strings.TrimSpace(strings.SplitN(strings.SplitN(l, ":", 2)[1], "=", 2)[0])
			var missing []string
			for _, f := range []string{"HttpOnly", "Secure", "SameSite"} {
				if !strings.Contains(strings.ToLower(l), strings.ToLower(f)) {
					missing = append(missing, f)
				}
			}
			if len(missing) > 0 && name != "" {
				add("cookie " + name + " holds a JWT without " + strings.Join(missing, "/"))
			}
		}
	}
	sort.Strings(leads)
	return leads
}

func jwtPart(s string) map[string]any {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		if b, err = base64.URLEncoding.DecodeString(s); err != nil {
			return nil
		}
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

var sensitiveClaims = map[string]bool{
	"password": true, "passwd": true, "secret": true, "ssn": true, "role": true, "roles": true,
	"isadmin": true, "admin": true, "permissions": true, "scope": true, "tenant": true, "tenantid": true,
	"email": true, "phone": true,
}

func jwtDescribe(where, tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	head, claims := jwtPart(parts[0]), jwtPart(parts[1])
	if head == nil || claims == nil {
		return ""
	}
	alg, _ := head["alg"].(string)
	var flags []string
	switch {
	case alg == "" || strings.EqualFold(alg, "none"):
		flags = append(flags, "alg "+emptyOr(alg, "(missing)")+" — unsigned")
	case strings.HasPrefix(strings.ToUpper(alg), "HS"):
		flags = append(flags, "alg "+alg+" — weak-secret / RS-HS confusion candidate")
	default:
		flags = append(flags, "alg "+alg)
	}
	if parts[2] == "" && !strings.EqualFold(alg, "none") {
		flags = append(flags, "empty signature")
	}
	for _, k := range []string{"kid", "jku", "x5u", "jwk", "x5c", "crit"} {
		if _, ok := head[k]; ok {
			flags = append(flags, "header "+k)
		}
	}
	if typ, _ := head["typ"].(string); typ != "" && !strings.EqualFold(typ, "JWT") && !strings.EqualFold(typ, "at+jwt") {
		flags = append(flags, "typ "+typ)
	}
	num := func(k string) (float64, bool) { v, ok := claims[k].(float64); return v, ok }
	exp, hasExp := num("exp")
	iat, hasIat := num("iat")
	switch {
	case !hasExp:
		flags = append(flags, "no exp — may never expire")
	case hasIat && exp-iat > 30*24*3600:
		flags = append(flags, "lifetime over 30 days")
	case exp > float64(time.Now().AddDate(1, 0, 0).Unix()):
		flags = append(flags, "expires over a year out")
	}
	var sens []string
	for k := range claims {
		if sensitiveClaims[strings.ToLower(strings.ReplaceAll(k, "_", ""))] {
			sens = append(sens, k)
		}
	}
	if len(sens) > 0 {
		sort.Strings(sens)
		flags = append(flags, "claims "+strings.Join(sens, ","))
	}
	return where + ": " + strings.Join(flags, "; ")
}

func emptyOr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// jwtHeaders: an account's own login headers, named only.
func jwtHeaders(h map[string]string) []jwtSource {
	var out []jwtSource
	for k, v := range h {
		out = append(out, jwtSource{"login header " + k, v})
	}
	return out
}
