package tools

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// File-upload leads: places osm already saw where the target takes a file,
// named for the model. Nothing is uploaded and nothing extra is requested;
// file names and values are never shown.

const uploadMost = 12

// uploadPaths: path words for endpoints whose job is taking a file. Not "media", "files" or "uploads": files are read there.
var uploadPaths = map[string]bool{
	"upload": true, "attachment": true, "avatar": true, "import": true,
}

// uploadFormLeads: file fields in a crawled form; nothing submitted.
func uploadFormLeads(method, action string, fields []string) []string {
	u, err := url.Parse(action)
	if err != nil || redirectAddress(u) == "" {
		return nil
	}
	if method = strings.ToUpper(strings.TrimSpace(method)); method == "" {
		method = "GET"
	}
	var out []string
	for _, f := range fields {
		name, rest, _ := strings.Cut(f, "(")
		if strings.HasPrefix(rest, "file)") {
			out = append(out, method+" "+redirectAddress(u)+"  file field "+strings.TrimSpace(name))
		}
	}
	return out
}

// uploadLeads notices upload endpoints among collected addresses.
func uploadLeads(addresses []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range addresses {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || redirectAddress(u) == "" || assetRE.MatchString(u.Path) {
			continue
		}
		for _, w := range pathWords(u.Path) {
			if uploadPaths[w] {
				lead := redirectAddress(u) + "  endpoint that takes a file (" + w + ")"
				if !seen[lead] && len(out) < uploadMost {
					seen[lead] = true
					out = append(out, lead)
				}
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

var uploadPartRE = regexp.MustCompile(`(?i)content-disposition:\s*form-data;[^\r\n]*filename=`)

// uploadBodyLeads: a multipart file part in a request body osm already sent
// or saw; the file name itself is never shown.
func uploadBodyLeads(method, rawURL, body string) []string {
	u, err := url.Parse(rawURL)
	if err != nil || redirectAddress(u) == "" || !uploadPartRE.MatchString(body) {
		return nil
	}
	return []string{method + " " + redirectAddress(u) + "  multipart file part in the request body"}
}

// uploadNote is the note appended to crawl/request output, "" when quiet.
func uploadNote(addresses, extra []string) string {
	leads := append(uploadLeads(addresses), extra...)
	slices.Sort(leads)
	leads = slices.Compact(leads)
	if len(leads) > uploadMost {
		leads = leads[:uploadMost]
	}
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] File-upload leads (leads, not findings; load \"file-upload\", prove only on your own account with a harmless file: first a good small file, note where it comes back and its Content-Type, then change one thing at a time - name, extension, part type):\n  " + strings.Join(leads, "\n  ")
}
