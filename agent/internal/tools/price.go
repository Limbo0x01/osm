package tools

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// Price/coupon leads: money-shaped fields the client itself sends, named for
// the model. Nothing extra is requested and no value is ever shown; the
// server should be the one computing prices, discounts and totals.

const priceMost = 12

// priceFields: field names that carry money or a discount decision.
// Compared with case, "-" and "_" removed.
var priceFields = map[string]bool{
	"price": true, "unitprice": true, "total": true, "totalprice": true,
	"subtotal": true, "amount": true, "discount": true, "discountamount": true,
	"coupon": true, "couponcode": true, "promo": true, "promocode": true,
	"voucher": true, "quantity": true, "qty": true, "currency": true,
	"shippingcost": true, "tax": true, "taxamount": true, "grandtotal": true,
}

// pricePaths: path words for endpoints where money changes hands.
var pricePaths = map[string]bool{
	"cart": true, "checkout": true, "order": true, "orders": true,
	"payment": true, "pay": true, "coupon": true, "promo": true,
	"voucher": true, "redeem": true, "purchase": true, "billing": true,
}

func priceField(name string) bool { return priceFields[redirectName(name)] }

// priceBodyFields: money-shaped field paths in a JSON or form body, names only.
func priceBodyFields(body string) []string {
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if path != "" && !seen[path] && len(out) < priceMost {
			seen[path] = true
			out = append(out, path)
		}
	}
	var walk func(v any, path string, depth int)
	walk = func(v any, path string, depth int) {
		if depth > 6 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				p := k
				if path != "" {
					p = path + "." + k
				}
				if priceField(k) {
					add(p)
				}
				walk(val, p, depth+1)
			}
		case []any:
			for _, e := range x {
				walk(e, path+"[]", depth+1)
			}
		}
	}
	var doc any
	if json.Unmarshal([]byte(body), &doc) == nil {
		walk(doc, "", 0)
	} else if vals, err := url.ParseQuery(body); err == nil {
		for name := range vals {
			if priceField(name) {
				add(name)
			}
		}
	}
	slices.Sort(out)
	return out
}

// priceLead: one line when a write request carries money-shaped fields, or a
// money endpoint is hit at all. "" when quiet.
func priceLead(method, rawURL, body string) string {
	u, err := url.Parse(rawURL)
	if err != nil || redirectAddress(u) == "" {
		return ""
	}
	fields := priceBodyFields(body)
	strong := false
	for _, f := range fields {
		name := f
		if i := len(name) - 1; i >= 0 {
			if j := lastDot(name); j >= 0 {
				name = name[j+1:]
			}
		}
		switch redirectName(name) {
		case "quantity", "qty", "currency", "tax":
		default:
			strong = true
		}
	}
	money := false
	for _, w := range pathWords(u.Path) {
		if pricePaths[w] {
			money = true
		}
	}
	if !strong && !money {
		return "" // a lone quantity/currency/tax field is ordinary traffic
	}
	lead := method + " " + redirectAddress(u)
	if len(fields) > 0 {
		lead += "  client sends " + strings.Join(fields, ",")
	}
	return lead
}

// priceFormLeads: money-shaped fields in a crawled form; nothing submitted.
func priceFormLeads(method, action string, fields []string) []string {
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
		if priceField(name) {
			out = append(out, method+" "+redirectAddress(u)+"  form field "+strings.TrimSpace(name))
		}
	}
	return out
}

// priceNote is the note appended to crawl/request output, "" when quiet.
func priceNote(leads []string) string {
	slices.Sort(leads)
	leads = slices.Compact(leads)
	if len(leads) > priceMost {
		leads = leads[:priceMost]
	}
	if len(leads) == 0 {
		return ""
	}
	return "\n[osm] Price/coupon leads (leads, not findings; load \"business-logic-errors\", prove only on your own account and never complete a purchase: change one value at a time - lower price, negative or huge quantity, reused coupon, other currency - and check whether the server recomputes or trusts what the client sent):\n  " + strings.Join(leads, "\n  ")
}

func lastDot(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			return i
		}
	}
	return -1
}
