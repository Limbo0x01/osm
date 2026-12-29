package main

import (
	_ "embed"
	"slices"
	"strings"
)

//go:embed guide.md
var guideText string

// recipes: how each program is called in a command, what it gives, and what reads that next. Each was tried in the
// sandbox. The guide holds those of the installed ones, so the model neither looks for them nor reads their help.
var recipes = []struct{ name, how string }{
	{"naabu", "naabu -silent -duc -host 10.0.0.5 -p 1-10000 -o open.txt gives ip:port lines. It takes addresses only: getent hosts NAME gives a name's"},
	{"nmap", "nmap -sT -Pn -sV -p 22,8443 HOST says what runs on ports that are open. Ports from open.txt: -p $(cut -d: -f2 open.txt | paste -sd,)"},
	{"httpx", "httpx -silent -nc -duc -l open.txt -title -sc -td takes hosts, host:port or addresses and gives the live web servers. For a file: -json -o live.json, with the fields url, status_code, title, tech, webserver"},
	{"jq", "jq -r '[.url, .status_code, .title] | @tsv' live.json makes a table; jq -r .url live.json > urls.txt the list for the next program"},
	{"nuclei", "load nuclei and call the nuclei tool with the addresses, or nuclei -silent -nc -duc -l urls.txt -tags tech -o found.txt (tags: tech, exposure, misconfig, cve, a product). No other template path is needed"},
	{"ffuf", "ffuf -s -ac -u URL/FUZZ -w ~/words.txt gives the paths that exist, a line each. Then open each with curl, and follow its links"},
	{"gobuster", "gobuster dir -q -u URL -w ~/words.txt gives path and status"},
	{"paramspider", "recon_lookup params DOMAIN runs paramspider for you and leaves the addresses with parameters in ~/recon-params.txt"},
	{"dalfox", "dalfox file ~/recon-params.txt --only-poc r,v --silence tests those parameter URLs for XSS; prefer it over testing parameters by hand, then prove a hit with prove_xss"},
	{"sqlmap", "sqlmap -u 'URL?id=1' --batch --tables, then the same with -T TABLE --dump; it remembers what it found"},
}

// programsGuide: what is installed, and how to use it as a chain.
func programsGuide() string {
	var b strings.Builder
	var plain []string
	for _, p := range programs {
		if p.path() == "" || p.name == browserName {
			continue
		}
		i := slices.IndexFunc(recipes, func(r struct{ name, how string }) bool { return r.name == p.name })
		if i >= 0 {
			b.WriteString("- " + recipes[i].how + ".\n")
		} else if !slices.Contains([]string{"subfinder", "bbot", "amass"}, p.name) {
			plain = append(plain, p.name)
		}
	}
	b.WriteString("- Also there: " + strings.Join(plain, ", ") + ".")
	if ms := missing(false); len(ms) > 0 {
		b.WriteString(" Not installed: " + strings.Join(ms, ", ") + " (the user types /install-tools).")
	}
	return b.String()
}

// guide tells the model what it can't see for itself: its sandbox, and osm's commands, from the list /help shows.
func guide(home, scope, model string) string {
	var b strings.Builder
	b.WriteString(strings.NewReplacer("%HOME%", home, "%SCOPE%", scope, "%MODEL%", model, "%PROGRAMS%", programsGuide()).Replace(guideText))
	b.WriteString("Commands: ")
	for i, c := range commands {
		if i > 0 {
			b.WriteString(" | ")
		}
		b.WriteString(c.Label + " " + strings.ReplaceAll(c.Detail, "  ", ": "))
	}
	return b.String()
}
