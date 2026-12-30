package recon

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	domainRE = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$`)
	asnRE    = regexp.MustCompile(`(?i)^as ?(\d{1,10})$`)
	findRE   = regexp.MustCompile(`(?i)[a-z0-9_](?:[a-z0-9_-]*\.)+[a-z][a-z0-9-]*[a-z0-9]`)
	// file names look like domains
	fileRE = regexp.MustCompile(`(?i)\.(js|mjs|ts|tsx|jsx|json|ya?ml|xml|html?|css|scss|py|rb|go|java|php|sh|md|txt|csv|log|conf|cfg|ini|env|lock|toml|properties|png|jpe?g|svg|gif|ico|zip|gz|tar|sql|pem|key|crt|exe|dll|so|class|jar|map|tf|gradle)$`)
	// company.co.uk: the second part belongs to the ending. shortcut: no public suffix list; add endings here when an apex comes out wrong
	secondRE = regexp.MustCompile(`^(co|com|net|org|gov|edu|ac|or|ne|go|gob|gouv|mil|nhs|govt)$`)
	// networks and zones that hold everybody's things
	providerRE = regexp.MustCompile(`(?i)amazon|aws|google|gcp|microsoft|azure|cloudflare|akamai|fastly|digitalocean|linode|ovh|hetzner|oracle|alibaba|tencent|rackspace|godaddy|squarespace|shopify|wpengine|automattic|heroku|netlify|vercel|incapsula|imperva|sucuri|edgecast|edgio|stackpath|cdn77|bunny|leaseweb|vultr|choopa|unified ?layer|salesforce|sendgrid|twilio|zendesk|proofpoint|mimecast|github`)
	sharedRE   = regexp.MustCompile(`(?i)(^|\.)(amazonaws\.com|awsglobalaccelerator\.com|elasticbeanstalk\.com|cloudfront\.net|azurewebsites\.net|azure\.com|azureedge\.net|azurefd\.net|cloudapp\.net|windows\.net|trafficmanager\.net|outlook\.com|office365\.com|onmicrosoft\.com|google(mail|usercontent|apis|hosted)?\.com|appspot\.com|salesforce\.com|exacttarget\.com|appsflyer\.com|cloudflare\.net|secureserver\.net|sendgrid\.com|mtasv\.net|mailgun\.net|hubspot\.com|braze\.com|statuspage\.io|goog|1e100\.net|cloudflare(ssl)?\.com|cloudflaressl\.com|akamai(edge|hd|zed|\.net)?\.net|edgekey\.net|edgesuite\.net|fastly(lb)?\.net|herokuapp\.com|herokudns\.com|netlify\.app|vercel\.app|github\.(io|com)|githubusercontent\.com|zendesk\.com|sendgrid\.net|mailgun\.org|pphosted\.com|mimecast\.com|shopify\.com|myshopify\.com|wpengine\.com|squarespace\.com|awsdns-.*|domaincontrol\.com|w3\.org|schema\.org|npmjs\.(com|org)|jsdelivr\.net|unpkg\.com|mozilla\.org|apache\.org|python\.org|docker\.(com|io)|gravatar\.com|letsencrypt\.org|gitlab\.com|atlassian\.net|okta\.com|auth0\.com|microsoftonline\.com|microsoft\.com|ultradns\..*|nsone\.net)$`)
)

// Normal: what kind of asset a text names, in one spelling. kind "" for free text such as a company's name.
func Normal(s string) (name, kind string) {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
	if m := asnRE.FindStringSubmatch(s); m != nil {
		return "AS" + m[1], "asn"
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String(), "ip"
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), "range"
	}
	s = strings.TrimPrefix(s, "*.")
	if domainRE.MatchString(s) {
		if Apex(s) == s {
			return s, "domain"
		}
		return s, "host"
	}
	return s, ""
}

// Apex: the domain somebody registered: acme.co.uk of vpn.acme.co.uk.
func Apex(host string) string {
	p := strings.Split(host, ".")
	n := 2
	if len(p) > 2 && len(p[len(p)-1]) == 2 && secondRE.MatchString(p[len(p)-2]) {
		n = 3
	}
	return strings.Join(p[max(0, len(p)-n):], ".")
}

// OfScope: what a scope names, as assets nobody has looked at. This machine and what is left out (!host) are none.
func OfScope(list string) (out []*Asset) {
	for _, s := range strings.Fields(strings.ReplaceAll(list, ",", " ")) {
		name, kind := Normal(s)
		if p, err := netip.ParsePrefix(name); err == nil && p.Addr().IsLoopback() {
			continue
		} else if a, err := netip.ParseAddr(name); err == nil && a.IsLoopback() {
			continue
		}
		if kind != "" && !slices.ContainsFunc(out, func(a *Asset) bool { return a.Name == name }) {
			out = append(out, &Asset{Kind: kind, Name: name, Own: Seed, Why: "in the scope", Sources: []string{"scope"}, Seen: time.Now().UTC()})
		}
	}
	return out
}

// Provider: a network or a zone where everybody's things live, so being there says nothing about whose it is.
func Provider(name string) bool {
	if domainRE.MatchString(name) {
		return sharedRE.MatchString(name)
	}
	return providerRE.MatchString(name)
}

// Names: the host names in a text, once each. A file name is none.
func Names(text string) (out []string) {
	seen := map[string]bool{}
	for _, h := range findRE.FindAllString(text, -1) {
		if h = strings.ToLower(h); !seen[h] && domainRE.MatchString(h) && !fileRE.MatchString(h) {
			seen[h], out = true, append(out, h)
		}
	}
	return out
}

// words of a name that say something: "T-Mobile USA, Inc." -> tmobile
func words(s string) (out []string) {
	dull := strings.Fields("inc llc ltd limited corp corporation company co gmbh ag sa plc group holding holdings international global the of and com net org as asn us usa uk eu network networks internet services service technologies technology online interactive systems communications telecom")
	s = strings.NewReplacer("-", "", "'", "").Replace(strings.ToLower(s))
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		if len(w) >= 3 && !slices.Contains(dull, w) {
			out = append(out, w)
		}
	}
	return out
}

// Alike: two names share a telling word: "TWITCH Twitch Interactive Inc." and twitch.tv.
func Alike(a, b string) bool {
	if n, k := Normal(b); k == "domain" || k == "host" {
		b, _, _ = strings.Cut(Apex(n), ".")
	}
	wa := words(a)
	return slices.ContainsFunc(words(b), func(w string) bool { return slices.Contains(wa, w) })
}
