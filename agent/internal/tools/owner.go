package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"osm/internal/recon"
)

type rdapEntity struct {
	Roles    []string
	VCard    []json.RawMessage `json:"vcardArray"`
	Entities []rdapEntity
}

// name: the organisation's. A person's stays out: who it is doesn't matter, and the map is kept.
func (e rdapEntity) name() (name string) {
	var fields [][]any
	if len(e.VCard) < 2 || json.Unmarshal(e.VCard[1], &fields) != nil {
		return ""
	}
	org, person := "", false
	for _, f := range fields {
		if len(f) < 4 {
			continue
		}
		v, _ := f[3].(string)
		switch f[0] {
		case "fn":
			name = v
		case "org":
			org = v
		case "kind":
			person = v == "individual"
		}
	}
	if org != "" {
		return org
	}
	if person {
		return "a person"
	}
	return name
}

// srcOwner asks the registries (RDAP, which replaced whois) who registered a domain, an address or a network. rdap.org knows which one to ask.
func (t *Tools) srcOwner(ctx context.Context, _ *recon.Map, q string) answer {
	_, kind := recon.Normal(q)
	what := map[string]string{"domain": "domain/", "ip": "ip/", "asn": "autnum/"}[kind]
	b, code, err := t.ask(ctx, "GET", "https://rdap.org/"+what+strings.TrimPrefix(q, "AS"), "")
	if err == nil && code == 404 {
		return answer{status: "empty", text: q + ": no registry with RDAP knows it. Some country domains have none: that says nothing about the target"}
	}
	if err == nil && code != 200 {
		err = fmt.Errorf("HTTP %d", code)
	}
	var r struct {
		Name, StartAddress, EndAddress, Country string
		Status                                  []string
		Entities                                []rdapEntity
		Events                                  []struct{ EventAction, EventDate string }
		Nameservers                             []struct{ LdhName string }
	}
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	if err != nil {
		return failed("RDAP", err)
	}
	l := []string{q + ":"}
	put := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			l = append(l, k+" "+cut(v, 200))
		}
	}
	put("name", r.Name)
	if r.StartAddress != "" {
		put("range", r.StartAddress+" - "+r.EndAddress)
	}
	put("country", r.Country)
	for _, role := range []string{"registrant", "registrar"} {
		for _, e := range r.Entities {
			if slices.Contains(e.Roles, role) {
				put(role, e.name())
			}
		}
	}
	for _, e := range r.Events {
		if e.EventAction == "registration" || e.EventAction == "expiration" {
			put(e.EventAction, e.EventDate[:min(10, len(e.EventDate))])
		}
	}
	var ns []string
	for _, n := range r.Nameservers {
		ns = append(ns, strings.ToLower(n.LdhName))
	}
	put("name servers", strings.Join(ns, " "))
	if kind == "domain" {
		put("status", strings.Join(r.Status, ", "))
	}
	return answer{status: "ok", text: strings.Join(l, "\n"), facts: []recon.Fact{{To: q, Kind: kind}}}
}
