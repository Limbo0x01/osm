package tools

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Workflow leads: numbered step sequences in collected addresses, named for
// the model. Nothing extra is requested here; proving one means jumping to
// the last step on the tester's own account and seeing if it sticks.

const workflowMost = 12

var (
	// step2, step-2, step_2, phase3, stage-1 in a path segment
	workflowStepRE = regexp.MustCompile(`(?i)^(step|phase|stage)[-_]?(\d{1,2})$`)
	// a bare small number as a segment, only counted under a flow word
	workflowNumRE = regexp.MustCompile(`^(\d{1,2})$`)
)

// workflowFlows: path words for multi-step flows worth skipping in.
var workflowFlows = map[string]bool{
	"checkout": true, "register": true, "registration": true, "signup": true,
	"verify": true, "verification": true, "onboarding": true, "setup": true,
	"wizard": true, "apply": true, "application": true, "kyc": true,
	"payment": true, "order": true, "booking": true, "enroll": true,
}

// workflowObjects: after these a bare number is which one, not which step.
var workflowObjects = map[string]bool{"order": true, "orders": true, "booking": true, "bookings": true, "application": true,
	"applications": true, "payment": true, "payments": true}

// workflowFinals: last-step words; reaching one directly is the test.
var workflowFinals = map[string]bool{
	"confirm": true, "complete": true, "completed": true, "finish": true,
	"success": true, "done": true, "thankyou": true, "activate": true,
}

// workflowLeads groups numbered steps by their flow pattern and names the
// sequence; a final-step address under a flow word is named on its own.
func workflowLeads(addresses []string) []string {
	groups := map[string]map[int]bool{}
	var finals []string
	for _, raw := range addresses {
		if f := strings.Fields(raw); len(f) > 0 {
			raw = f[0]
		} else {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || redirectAddress(u) == "" {
			continue
		}
		segs := strings.Split(u.Path, "/")
		flow := false
		for _, w := range pathWords(u.Path) {
			if workflowFlows[w] {
				flow = true
			}
		}
		for i, s := range segs {
			if m := workflowStepRE.FindStringSubmatch(s); m != nil {
				n, _ := strconv.Atoi(m[2])
				pat := slices.Clone(segs)
				pat[i] = m[1] + "{n}"
				key := u.Host + strings.Join(pat, "/")
				if groups[key] == nil {
					groups[key] = map[int]bool{}
				}
				groups[key][n] = true
			} else if flow && i > 0 && !workflowObjects[strings.ToLower(segs[i-1])] {
				if m := workflowNumRE.FindStringSubmatch(s); m != nil {
					n, _ := strconv.Atoi(m[1])
					if n >= 1 && n <= 12 {
						pat := slices.Clone(segs)
						pat[i] = "{n}"
						key := u.Host + strings.Join(pat, "/")
						if groups[key] == nil {
							groups[key] = map[int]bool{}
						}
						groups[key][n] = true
					}
				}
			}
		}
		for name, vals := range u.Query() {
			if (name == "step" || name == "phase" || name == "stage") && len(vals) > 0 {
				if n, err := strconv.Atoi(vals[0]); err == nil && n >= 1 && n <= 12 {
					key := u.Host + u.Path + "?" + name + "={n}"
					if groups[key] == nil {
						groups[key] = map[int]bool{}
					}
					groups[key][n] = true
				}
			}
		}
		if flow {
			for _, w := range pathWords(u.Path) {
				if workflowFinals[w] {
					finals = append(finals, redirectAddress(u)+"  final-step address")
					break
				}
			}
		}
	}
	var out []string
	for pattern, steps := range groups {
		if len(steps) < 2 {
			continue // one numbered address is not a sequence yet
		}
		nums := make([]int, 0, len(steps))
		for n := range steps {
			nums = append(nums, n)
		}
		slices.Sort(nums)
		parts := make([]string, len(nums))
		for i, n := range nums {
			parts[i] = strconv.Itoa(n)
		}
		out = append(out, pattern+"  steps seen: "+strings.Join(parts, ","))
	}
	out = append(out, finals...)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > workflowMost {
		out = out[:workflowMost]
	}
	return out
}

// workflowNote is the note appended to crawl output, "" when quiet.
func workflowNote(leads []string) string {
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] Workflow leads (leads, not findings; load \"business-logic-errors\", prove only on your own account: start the flow fresh and jump straight to the last step or the final address, skipping payment/verification steps, and check whether the server lets it stick or sends you back):\n  " + strings.Join(leads, "\n  ")
}
