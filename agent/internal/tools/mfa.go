package tools

import (
	"net/url"
	"slices"
	"strings"
)

// MFA leads: second-factor verify endpoints and code fields in traffic
// already collected, named for the model. Tight on purpose: a code word
// alone is not enough, it must sit with a verify action or a code field.
// Nothing extra is requested here and no code value is ever shown.

const mfaMost = 12

var (
	mfaWords   = map[string]bool{"mfa": true, "2fa": true, "totp": true, "otp": true}
	mfaActions = map[string]bool{
		"verify": true, "validate": true, "check": true, "confirm": true,
		"challenge": true, "authenticate": true,
	}
	mfaFields = map[string]bool{
		"otp": true, "otpcode": true, "totp": true, "totpcode": true,
		"mfa": true, "mfacode": true, "2fa": true, "2facode": true,
		"verificationcode": true, "authcode": true, "onetimecode": true,
	}
)

// mfaLead: one line when a collected address is a second-factor verify
// endpoint (code word + verify action in the path). "" when quiet.
func mfaLead(method, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || redirectAddress(u) == "" {
		return ""
	}
	code, action := false, false
	for _, w := range pathWords(u.Path) {
		if mfaWords[w] {
			code = true
		}
		if mfaActions[w] {
			action = true
		}
	}
	if !code || !action {
		return ""
	}
	if method = strings.ToUpper(strings.TrimSpace(method)); method == "" {
		method = "GET"
	}
	return method + " " + redirectAddress(u) + "  second-factor verify endpoint"
}

// mfaLeads scans collected addresses.
func mfaLeads(addresses []string) []string {
	var out []string
	for _, a := range addresses {
		if lead := mfaLead("GET", a); lead != "" {
			out = append(out, lead)
		}
	}
	return out
}

// mfaFormLeads: code fields in a crawled form; nothing submitted.
func mfaFormLeads(method, action string, fields []string) []string {
	u, err := url.Parse(action)
	if err != nil || redirectAddress(u) == "" {
		return nil
	}
	if method = strings.ToUpper(strings.TrimSpace(method)); method == "" {
		method = "GET"
	}
	var out []string
	for _, f := range fields {
		name, _, _ := strings.Cut(f, "(")
		if mfaFields[redirectName(strings.TrimSpace(name))] {
			out = append(out, method+" "+redirectAddress(u)+"  code field "+strings.TrimSpace(name))
		}
	}
	return out
}

// mfaNote is the note appended to crawl/request output, "" when quiet.
func mfaNote(leads []string) string {
	slices.Sort(leads)
	leads = slices.Compact(leads)
	if len(leads) > mfaMost {
		leads = leads[:mfaMost]
	}
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] MFA leads (leads, not findings; load \"mfa-bypass\", prove only on your own account: a few wrong codes to see whether attempts are limited or locked, the same code twice to see whether it is single-use, and an old code to see whether it expires; stop at proof, never brute-force):\n  " + strings.Join(leads, "\n  ")
}
