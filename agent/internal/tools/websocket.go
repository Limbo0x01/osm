package tools

import (
	"regexp"
	"sort"
	"strings"
)

// websocketLeads notices realtime endpoints in what osm already collected: ws/wss addresses,
// WebSocket constructor endpoints, and socket.io/sockjs paths. Leads only: nothing is
// connected to, and query values (which may carry tokens) are never shown.
var (
	wsAddrRE   = regexp.MustCompile(`(?i)\bwss?://[^\s"'` + "`" + `<>\\]+`)
	wsCtorRE   = regexp.MustCompile(`(?i)new\s+(?:window\.)?WebSocket\s*\(\s*["'` + "`" + `]([^"'` + "`" + `\s]{1,200})["'` + "`" + `]`)
	socketIORE = regexp.MustCompile(`(?i)(?:[a-z][a-z0-9+.-]*://)?[^\s"'` + "`" + `<>]*/(?:socket\.io|sockjs)(?:/[^\s"'` + "`" + `<>]*)?`)
	ioCallRE   = regexp.MustCompile(`(?i)\bio(?:\.connect)?\s*\(\s*["'` + "`" + `]([^"'` + "`" + `\s]{1,200})["'` + "`" + `]`)
)

func cleanWSLead(s string) string {
	s = strings.TrimRight(s, ".,);]")
	if i := strings.Index(s, "?"); i >= 0 {
		s = s[:i] + "?…"
	}
	if i := strings.Index(s, "#"); i >= 0 {
		s = s[:i]
	}
	return s
}

func websocketLeads(texts ...string) []string {
	seen := map[string]bool{}
	var leads []string
	add := func(kind, v string) {
		v = cleanWSLead(strings.TrimSpace(v))
		if v == "" || len(v) > 220 {
			return
		}
		lead := kind + " " + v
		if !seen[lead] && len(leads) < 12 {
			seen[lead] = true
			leads = append(leads, lead)
		}
	}
	for _, text := range texts {
		if len(text) > 1<<20 {
			text = text[:1<<20]
		}
		for _, m := range wsCtorRE.FindAllStringSubmatch(text, -1) {
			add("WebSocket endpoint", m[1])
		}
		for _, m := range wsAddrRE.FindAllString(text, -1) {
			add("WebSocket address", m)
		}
		for _, m := range socketIORE.FindAllString(text, -1) {
			add("socket.io/sockjs path", m)
		}
		for _, m := range ioCallRE.FindAllStringSubmatch(text, -1) {
			if strings.Contains(m[1], "/") {
				add("socket.io endpoint", m[1])
			}
		}
	}
	sort.Strings(leads)
	return leads
}

func websocketNote(texts ...string) string {
	leads := websocketLeads(texts...)
	if len(leads) == 0 {
		return ""
	}
	return "\n\n[osm] WebSocket leads (leads, not findings; load \"web-sockets\"): realtime endpoints osm already saw. Check handshake Origin/token (CSWSH) and message authz/injection, proving only with your own accounts:\n- " +
		strings.Join(leads, "\n- ")
}
