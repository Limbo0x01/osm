package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// crawl opens an app in a real browser: its scripts then ask for the addresses that no page or script names in full.

const (
	crawlPages   = 15
	crawlSeconds = 90
)

// verb: a link that says it changes something, whatever its address: "Delete", "Log out".
const verb = `(?i)^\W*` + drasticWord + `\b`

func crawlSchema(who string) []string {
	if _, err := Browser(); err != nil {
		return nil
	}
	return []string{`{"type": "function", "function": {"name": "crawl", "description": "Open the app in a real browser, logged in as account (` + who + `), follow its links (up to ` + fmt.Sprint(crawlPages) + ` pages) and list every address its pages and scripts ask for, with forms, hidden and file fields and fields outside any form marked. It only reads and submits nothing. Call it once early in a hunt, with the start page: it finds addresses that request_as can't see in the scripts.", "parameters": {"type": "object", "properties": {"account": {"type": "string"}, "url": {"type": "string"}}, "required": ["account", "url"]}}}`}
}

// crawlOpts: what browser.py needs to open pages and only read.
func (t *Tools) crawlOpts(box Box, pages, seconds int) map[string]any {
	program, _ := browserLogin(t.Extra.Headers)
	acts := drasticRE.String()
	if re := t.described(); re != nil {
		acts += "|" + re.String()
	}
	every := 0.0
	if box.Rate > 0 {
		every = 1 / float64(box.Rate)
	}
	return map[string]any{"pages": pages, "seconds": seconds, "every": every, "program": program, "acts": acts, "verb": verb,
		"path": pathRE.String(), "api": apiRE.String(), "asset": assetRE.String()}
}

func (t *Tools) crawl(ctx context.Context, name, rawURL string) Result {
	rawURL = tidy.Replace(rawURL)
	in := "GET " + rawURL + " as " + name + ", and the pages it links to, in a browser"
	a, err := t.login(name, rawURL)
	if err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	chrome, err := Browser()
	if err != nil {
		return t.refuse(in, err.Error())
	}
	if r, ok := t.allowed(ctx, "crawl", in); !ok {
		return r
	}
	start := time.Now()
	first, code := t.fetch(ctx, a, "GET", rawURL, "") // renews a login that ran out
	if code != 0 {
		return Result{Input: in, Ran: true, Exit: code, Took: time.Since(start), Out: "the page didn't answer: " + t.Box.Limit(first, 0)}
	}
	if t.stopped(rawURL) {
		return Result{Input: in, Ran: true, Took: time.Since(start), Out: "the start page answered HTTP " + status(first)}
	}
	a, _ = t.current(a)
	headers, cookies := browserLogin(a.Headers)
	_, more := browserLogin(t.Extra.Headers)
	box := t.box()
	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	opts := js(t.crawlOpts(box, crawlPages, crawlSeconds))
	t.pace(ctx)
	ctx, cancel := context.WithTimeout(ctx, (crawlSeconds+60)*time.Second)
	defer cancel()
	cmd := box.command(ctx, "python3", "-I", "-c", browserPy, chrome, rawURL, origin(rawURL), js(headers), js(append(more, cookies...)), opts)
	var out Capped
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()
	var got struct {
		Pages, Left, API, Scripts []string
		Calls                     [][2]any
		Unsent                    [][3]any
		Forms                     [][4]any
		Stop                      string
	}
	_, line, ok := strings.Cut(out.String(), "osm-crawl ")
	line, _, _ = strings.Cut(line, "\n")
	if !ok || json.Unmarshal([]byte(line), &got) != nil {
		return Result{Input: in, Ran: true, Exit: 1, Took: time.Since(start), Out: fmt.Sprintf("the browser failed (%v): %.300s", runErr, t.maskLogins(out.String()))}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d pages opened, %d more linked. Addresses the app asked for:\n", len(got.Pages), len(got.Left))
	for _, c := range got.Calls {
		u, st := fmt.Sprint(c[0]), fmt.Sprint(c[1])
		fmt.Fprintf(&b, "%s  %s %s\n", u, name, st)
		// the guard learns of refusals as if osm had sent these itself
		t.observe(ctx, a, "GET", u, "", "HTTP/1.1 "+st+"\n\n")
	}
	t.tooFast("HTTP/1.1 " + got.Stop + "\n\n")
	list := func(title string, l []string) {
		if len(l) > 60 {
			l = append(l[:60:60], fmt.Sprintf("… %d more", len(l)-60))
		}
		if len(l) > 0 {
			b.WriteString("\n" + title + ":\n" + strings.Join(l, "\n") + "\n")
		}
	}
	forms := formatForms(got.Forms)
	var unsent []string
	for _, u := range got.Unsent {
		unsent = append(unsent, strings.TrimSpace(fmt.Sprintf("%v %v %v", u[0], u[1], u[2])))
	}
	list("Linked, not opened", got.Left)
	list("API addresses in the scripts it loaded", got.API)
	list("Forms (nothing was submitted; try their fields, hidden and file ones too, with prove_xss)", forms)
	list("Held back, as these may change something", unsent)
	var csrfForms []csrfForm
	for _, f := range got.Forms {
		form := csrfForm{Method: fmt.Sprint(f[0]), Action: fmt.Sprint(f[1])}
		if fields, ok := f[2].([]any); ok {
			for _, field := range fields {
				form.Fields = append(form.Fields, fmt.Sprint(field))
			}
		}
		csrfForms = append(csrfForms, form)
	}
	var held []string
	for _, u := range got.Unsent {
		held = append(held, fmt.Sprint(u[1]))
	}
	if note := csrfNote(csrfForms, held, first); note != "" {
		b.WriteString(note + "\n")
	}
	seen := append(append(append([]string{}, got.Pages...), got.Left...), got.API...)
	for _, c := range got.Calls {
		seen = append(seen, fmt.Sprint(c[0]))
	}
	var ssrfExtra []string
	var redirectExtra []string
	var uploadExtra []string
	var priceExtra []string
	var mfaExtra []string
	var massExtra []string
	for _, f := range got.Forms {
		var fields []string
		if list, ok := f[2].([]any); ok {
			for _, field := range list {
				fields = append(fields, fmt.Sprint(field))
			}
		}
		ssrfExtra = append(ssrfExtra, ssrfFormLeads(fmt.Sprint(f[0]), fmt.Sprint(f[1]), fields)...)
		redirectExtra = append(redirectExtra, redirectFormLeads(fmt.Sprint(f[0]), fmt.Sprint(f[1]), fields)...)
		uploadExtra = append(uploadExtra, uploadFormLeads(fmt.Sprint(f[0]), fmt.Sprint(f[1]), fields)...)
		priceExtra = append(priceExtra, priceFormLeads(fmt.Sprint(f[0]), fmt.Sprint(f[1]), fields)...)
		mfaExtra = append(mfaExtra, mfaFormLeads(fmt.Sprint(f[0]), fmt.Sprint(f[1]), fields)...)
		if lead := massAssignFormLead(fmt.Sprint(f[0]), fmt.Sprint(f[1]), fields); lead != "" {
			massExtra = append(massExtra, lead)
		}
	}
	if note := ssrfNote(seen, ssrfExtra); note != "" {
		b.WriteString(note + "\n")
	}
	if note := redirectNote(seen, redirectExtra); note != "" {
		b.WriteString(note + "\n")
	}
	if note := massAssignNote(massExtra); note != "" {
		b.WriteString(note + "\n")
	}
	if note := oauthNote(seen); note != "" {
		b.WriteString(note + "\n")
	}
	if note := uploadNote(seen, uploadExtra); note != "" {
		b.WriteString(note + "\n")
	}
	if note := priceNote(priceExtra); note != "" {
		b.WriteString(note + "\n")
	}
	if note := raceNote(raceLeads(seen)); note != "" {
		b.WriteString(note + "\n")
	}
	if note := workflowNote(workflowLeads(seen)); note != "" {
		b.WriteString(note + "\n")
	}
	if note := mfaNote(append(mfaLeads(seen), mfaExtra...)); note != "" {
		b.WriteString(note + "\n")
	}
	if note := t.coverageNote(seen); note != "" {
		b.WriteString(note + "\n")
	}
	if note := supabaseNote(seen); note != "" {
		b.WriteString(note + "\n")
	}
	if note := apiVerNote(seen); note != "" {
		b.WriteString(note + "\n")
	}
	if got.Stop != "" {
		b.WriteString("\n(the crawl ended early: the target answered HTTP " + got.Stop + ")\n")
	}
	if len(t.accountNames()) > 0 {
		var seen []string
		seen = append(seen, got.Pages...)
		seen = append(seen, got.Left...)
		seen = append(seen, got.API...)
		for _, c := range got.Calls {
			seen = append(seen, fmt.Sprint(c[0]))
		}
		var extra []string
		for _, f := range got.Forms {
			var fields []string
			if list, ok := f[2].([]any); ok {
				for _, e := range list {
					fields = append(fields, fmt.Sprint(e))
				}
			}
			extra = append(extra, formLeads(fmt.Sprint(f[0]), fmt.Sprint(f[1]), fields)...)
		}
		b.WriteString(accessLeadsExtra(seen, extra))
	}
	{
		src := []jwtSource{{"start page answer", first}}
		for _, l := range [][]string{got.Pages, got.Left, got.API} {
			for _, u := range l {
				src = append(src, jwtSource{"collected address", u})
			}
		}
		for _, c := range got.Calls {
			src = append(src, jwtSource{"collected address", fmt.Sprint(c[0])})
		}
		b.WriteString(jwtNote(append(src, jwtHeaders(a.Headers)...)...))
	}
	b.WriteString(resetNote(append(append(append([]string{}, got.Left...), got.API...), forms...)))
	b.WriteString("\nNothing was clicked, so what only a button opens is missing. Test these with request_as.")
	var addrs []string
	addrs = append(addrs, got.Pages...)
	addrs = append(addrs, got.Left...)
	addrs = append(addrs, got.API...)
	for _, c := range got.Calls {
		addrs = append(addrs, fmt.Sprint(c[0]))
	}
	b.WriteString(websocketNote(addrs...))
	text := b.String()
	if u, err := url.QueryUnescape(text); err == nil && t.maskLogins(u) != u { // a login in an address, encoded
		text = u
	}
	text += graphqlNote(graphqlLeads(addrs, first))
	text = t.Box.Limit(t.maskLogins(text), 0) + corsNote([]corsSeen{{rawURL, first}})
	if u, err := url.Parse(rawURL); err == nil && got.Stop == "" { // also those that no page and no script names
		text += t.readScripts(ctx, u, got.Scripts, "")
	}
	return Result{Out: text, Input: in, Ran: true, Took: time.Since(start)}
}

// formatForms names each form's fields and marks what a reader would miss: hidden and file
// fields, search forms, forms with no submit button, fields outside any form. Deduped, bounded.
func formatForms(forms [][4]any) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range forms {
		line := fmt.Sprintf("%v %v %v", f[0], f[1], f[2])
		if flags := fmt.Sprint(f[3]); flags != "" && flags != "<nil>" {
			line += " (" + flags + ")"
		}
		if !seen[line] && len(out) < 60 {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out
}
