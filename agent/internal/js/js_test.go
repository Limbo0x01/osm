package js

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func texts(kind string, fs []Find) (out []string) {
	for _, f := range fs {
		if f.Kind == kind {
			out = append(out, f.Text)
		}
	}
	return out
}

func TestCallsWithMethodAndFields(t *testing.T) {
	code := "const API_BASE = '/api/v2';\n" + `
fetch(API_BASE + "/orders/" + order.id);
fetch(` + "`${API_BASE}/users/${user.id}/role`" + `, {method: "PUT", headers: h(), body: JSON.stringify({role: r, reason})});
axios.post("/api/pay", {amount: a, coupon: c.code}, {headers: {x: 1}});
axios({url: "/api/export", method: 'delete', params: {format: f}});
const o = await http.get<Order[]>("/api/search?q=" + q + "&owner=" + o);
$.ajax({type: "POST", url: "/legacy/save.php", data: {id: 1, note: n}});
x.open("PATCH", "/api/notes/" + e, !0);
new WebSocket("wss://shop.test/live");
i.get("/api/items", {params: {page: p}});
class S { hostServer = env.host; host = this.hostServer + "/rest/admin"; v(){ return this.http.get(this.host + "/version") } }
class T { host = ` + "`${this.hostServer}/rest/cards`" + `; del(e){ return this.http.delete(this.host + "/" + e) } }
headers.get("x/y"); map.delete("a b/c"); params.get("next");
`
	got := texts("call", Read("a.js", code))
	want := []string{
		"GET /api/v2/orders/{id}",
		"PUT /api/v2/users/{id}/role  body: role, reason",
		"POST /api/pay  body: amount, coupon",
		"DELETE /api/export  query: format",
		"GET /api/search?q={q}&owner={o}",
		"POST /legacy/save.php  body: id, note",
		"PATCH /api/notes/{e}",
		"WS wss://shop.test/live",
		"GET /api/items  query: page",
		"GET {hostServer}/rest/admin/version",
		"DELETE {hostServer}/rest/cards/{e}",
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %q", w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d calls, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
}

func TestNamesWorthKnowing(t *testing.T) {
	code := `
const Q = gql` + "`mutation SetRole($id: ID!, $role: Role!) { setRole(id: $id, role: $role) { id } }`" + `;
if (user.role === "superadmin" || user.roles.includes('support')) show();
if (can("orders:refund") && flags.isEnabled("new-refunds")) x();
const routes = [{path: "/admin/audit", component: A}, {path: "about", component: B}, {path: "x/y.png"}, {path:"accounting",canActivate:[G]}];
const cfg = {awsKey: "AKIAIOSFODNN7EXAMPLQ", stripe: "pk_live_51H8abcdefghijklmnop", clientSecret: "f3Jk29dLqPz81mXv", password: "password", apiKey: "YOUR_API_KEY"};
`
	fs := Read("b.js", code)
	for kind, want := range map[string][]string{
		"graphql": {"mutation SetRole($id: ID!, $role: Role!)"},
		"role":    {"superadmin", "support", "orders:refund"},
		"flag":    {"new-refunds"},
		"route":   {"/admin/audit", "/about", "/accounting"},
	} {
		if got := texts(kind, fs); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", kind, got, want)
		}
	}
	keys := strings.Join(texts("key", fs), "\n")
	if n := len(texts("key", fs)); n != 2 || !strings.Contains(keys, "AWS") || !strings.Contains(keys, "clientSecret") {
		t.Errorf("%d keys:\n%s", n, keys)
	}
	if strings.Contains(keys, "EXAMPLQ") || strings.Contains(keys, "1mXv") {
		t.Error("a key is shown whole: " + keys)
	}
}

// Each planted hole has a twin that is safe.
func TestBrowserBugs(t *testing.T) {
	for name, c := range map[string]struct {
		code string
		want []string // parts of the one lead; none: safe
	}{
		"html from a parameter":           {`const p = new URLSearchParams(location.search); const m = p.get("msg"); box.innerHTML = "<b>" + m + "</b>";`, []string{"HTML", "msg"}},
		"html, cleaned":                   {`const p = new URLSearchParams(location.search); const m = p.get("msg"); box.innerHTML = DOMPurify.sanitize(m);`, nil},
		"html, cleaned before":            {`const p = new URLSearchParams(location.search); const m = escapeHtml(p.get("msg")); box.innerHTML = m;`, nil},
		"html of its own":                 {`const p = new URLSearchParams(location.search); go(p.get("msg")); box.innerHTML = "<b>hello</b>";`, nil},
		"minified, hash":                  {`function a(){var e=decodeURIComponent(location.hash.slice(1));document.getElementById("x").innerHTML=e}`, []string{"HTML", "#"}},
		"minified, same name elsewhere":   {`function a(){var e=location.hash;return e}` + strings.Repeat("function z(){return 1}", 100) + `function b(e){n.innerHTML=e}`, nil},
		"react":                           {`const [q] = useSearchParams(); return h("div", {dangerouslySetInnerHTML: {__html: q.get("intro")}});`, []string{"HTML", "intro"}},
		"eval":                            {`const cb = new URL(location.href).searchParams.get("cb"); eval(cb + "()");`, []string{"runs as code", "cb"}},
		"redirect":                        {`const next = new URLSearchParams(window.location.search).get("next"); if (ok) window.location.href = next;`, []string{"goes to", "next"}},
		"redirect, own path in front":     {`const next = new URLSearchParams(window.location.search).get("next"); window.location.href = "/app/" + next;`, nil},
		"redirect, allowed list":          {`const next = new URLSearchParams(window.location.search).get("next"); if (ALLOWED.includes(next)) window.location.href = next;`, nil},
		"redirect, weak check":            {`const next = new URLSearchParams(window.location.search).get("next"); if (next.startsWith("/")) location.assign(next);`, []string{"goes to", "next", "startsWith"}},
		"reload":                          {`location.href = location.pathname + "?tab=2";`, nil},
		"message, no origin":              {`window.addEventListener("message", (ev) => { setToken(ev.data.token); });`, []string{"any site"}},
		"message, into the page":          {`window.addEventListener("message", function(ev) { out.innerHTML = ev.data.html; });`, []string{"any site", "HTML"}},
		"message, origin checked":         {`window.addEventListener("message", (ev) => { if (ev.origin !== "https://pay.shop.test") return; out.innerHTML = ev.data.html; });`, nil},
		"message, origin checked weakly":  {`window.addEventListener("message", (ev) => { if (ev.origin.indexOf("shop.test") < 0) return; setToken(ev.data); });`, []string{"origin", "indexOf"}},
		"message, handler by name":        {`function onMsg(e){ setToken(e.data) } window.addEventListener("message", onMsg, false);`, []string{"any site"}},
		"message, handler by name, safe":  {`function onMsg(e){ if(e.origin!==location.origin)return; setToken(e.data) } window.addEventListener("message", onMsg, false);`, nil},
		"message of a worker":             {`worker.addEventListener("message", (e) => done(e.data)); ws.onmessage = (e) => show(e.data); port.onmessage = f;`, nil},
		"token to any window":             {`parent.postMessage({type: "login", token: s.accessToken}, "*");`, []string{"postMessage", "any site"}},
		"nothing secret to any window":    {`parent.postMessage({type: "resize", height: 10}, "*");`, nil},
		"token to its own window":         {`parent.postMessage({type: "login", token: s.accessToken}, "https://shop.test");`, nil},
		"angular, snapshot":               {"let e=this.route.snapshot.queryParams.q;e&&(e=e.trim(),this.v=this.sanitizer.bypassSecurityTrustHtml(e))", []string{"HTML", `"q"`}},
		"angular, subscribe":              {`this.route.queryParams.subscribe(p => { this.v = this.sanitizer.bypassSecurityTrustHtml(p.note); });`, []string{"HTML", `"note"`}},
		"angular, it sets the address":    {`let i = {queryParams: {q: t}}; this.v = this.sanitizer.bypassSecurityTrustHtml(i);`, nil},
		"a variable that is overwritten?": {`let t = "x"; t = document.referrer; list.insertAdjacentHTML("beforeend", "<i>" + t + "</i>");`, []string{"HTML", "referrer"}},
	} {
		got := texts("sink", Read("c.js", c.code))
		if len(c.want) == 0 {
			if len(got) > 0 {
				t.Errorf("%s: false: %q", name, got)
			}
			continue
		}
		all := strings.Join(got, "\n")
		for _, w := range c.want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: %q lacks %q", name, all, w)
			}
		}
	}
}

// Every framework and plain sink added after innerHTML, each with the
// address parameter "x" flowing in, and safe twins that must stay quiet.
func TestMoreSinks(t *testing.T) {
	src := `const q = new URLSearchParams(location.search).get("x"); `
	for name, c := range map[string]struct {
		code string
		want []string
	}{
		"react dangerouslySetInnerHTML": {src + `return h("div", {dangerouslySetInnerHTML: {__html: q}});`, []string{"HTML", "x"}},
		"vue v-html":                    {src + "const t = `<div v-html=\"q\"></div>`;", []string{"HTML"}},
		"vue compiled domProps":         {src + `return h("div", {domProps: {innerHTML: q}});`, []string{"HTML", "x"}},
		"vue compiled vHtml":            {src + `return withDirectives(h("div"), [[vHtml, q]]);`, []string{"HTML", "x"}},
		"angular [innerHTML]":           {src + "const t = `<div [innerHTML]=\"q\"></div>`;", []string{"HTML"}},
		"angular bind-innerHTML":        {src + "const t = `<div bind-innerHTML=\"q\"></div>`;", []string{"HTML"}},
		"angular compiled property":     {src + `ɵɵproperty("innerHTML", q);`, []string{"HTML", "x"}},
		"svelte @html":                  {src + "const t = `{@html q}`;", []string{"HTML"}},
		"handlebars triple":             {src + "const t = `{{{q}}}`;", []string{"HTML"}},
		"lit unsafeHTML":                {src + "return html`<div>${unsafeHTML(q)}</div>`;", []string{"HTML", "x"}},
		"bracket innerHTML":             {src + `box['innerHTML'] = q;`, []string{"HTML", "x"}},
		"bracket outerHTML":             {src + `box["outerHTML"] += q;`, []string{"HTML", "x"}},
		"bracket srcdoc":                {src + "frame[`srcdoc`] = q;", []string{"HTML", "x"}},
		"jsx srcDoc":                    {src + `return h("iframe", {srcDoc: q});`, []string{"HTML", "x"}},
		"setAttribute onclick":          {src + `box.setAttribute("onclick", q);`, []string{"runs as code", "x"}},
		"setAttribute href":             {src + `link.setAttribute("href", q);`, []string{"address", "x"}},
		"setAttributeNS xlink:href":     {src + `link.setAttributeNS(ns, "xlink:href", q);`, []string{"address", "x"}},
		"setAttribute chosen name":      {src + `box.setAttribute(q, "1");`, []string{"attribute name", "x"}},
		"renderer setProperty":          {src + `renderer.setProperty(box, "innerHTML", q);`, []string{"HTML", "x"}},
		"href assignment":               {src + `link.href = q;`, []string{"address", "x"}},
		"src assignment":                {src + `frame.src = q;`, []string{"address", "x"}},
		"form action assignment":        {src + `form.action = q;`, []string{"address", "x"}},
		"bracket href assignment":       {src + `link['href'] = q;`, []string{"address", "x"}},
		"object data assignment":        {src + `objectEl.data = q;`, []string{"address", "x"}},
		"embed data assignment":         {src + `embedEl.data = q;`, []string{"address", "x"}},
		"DOMParser text/html":           {src + `const d = new DOMParser().parseFromString(q, "text/html");`, []string{"parsed as an HTML", "x"}},
		"jquery append":                 {src + `$("#box").append(q);`, []string{"HTML", "x"}},
		"jquery prepend html":           {src + `$("#box").prepend("<b>" + q + "</b>");`, []string{"HTML", "x"}},
		"jquery replaceWith":            {src + `$("#box").replaceWith(q);`, []string{"HTML", "x"}},
		"zepto after":                   {src + `$("#box").after(q);`, []string{"HTML", "x"}},
		"document bracket write":        {src + `document['write'](q);`, []string{"HTML", "x"}},
		// Safe twins.
		"textContent":            {src + `box.textContent = q;`, nil},
		"insertAdjacentText":     {src + `box.insertAdjacentText("beforeend", q);`, nil},
		"setAttribute title":     {src + `box.setAttribute("title", q);`, nil},
		"append text node":       {src + `$("#box").append(document.createTextNode(q));`, nil},
		"DOMParser text/xml":     {src + `const d = new DOMParser().parseFromString(q, "text/xml");`, nil},
		"cleaned append":         {src + `$("#box").append(DOMPurify.sanitize(q));`, nil},
		"own href":               {src + `link.href = "/app/home";`, nil},
		"data of a plain object": {src + `state.data = q;`, nil},
	} {
		got := texts("sink", Read("acme.test.js", c.code))
		if len(c.want) == 0 {
			if len(got) > 0 {
				t.Errorf("%s: false: %q", name, got)
			}
			continue
		}
		all := strings.Join(got, "\n")
		for _, w := range c.want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: %q lacks %q", name, all, w)
			}
		}
	}
}

func TestPlaces(t *testing.T) {
	fs := Read("d.js", "\n\n  fetch('/api/a');\n")
	if len(fs) != 1 || fs[0].At != "d.js:3" || fs[0].Code != "fetch('/api/a');" {
		t.Errorf("%+v", fs)
	}
	fs = Read("min.js", strings.Repeat("x;", 5000)+"fetch('/api/a');"+strings.Repeat("y;", 5000))
	if len(fs) != 1 || fs[0].At != "min.js:99" || len(fs[0].Code) > 400 || !strings.Contains(fs[0].Code, "/api/a") {
		t.Errorf("%+v", fs)
	}
}

func TestSourceMaps(t *testing.T) {
	m := `{"version":3,"sources":["webpack://shop/./src/admin/Users.tsx","webpack://shop/webpack/bootstrap","webpack://shop/./node_modules/react/index.js","../../../../etc/passwd"],"sourcesContent":["export const a = 1","boot","react","x"]}`
	got := Sources([]byte(m))
	if len(got) != 2 || got["src/admin/Users.tsx"] != "export const a = 1" || got["etc/passwd"] != "x" {
		t.Errorf("%q", got)
	}
	if Sources([]byte("<html>")) != nil || Sources([]byte(`{"sources":["a"]}`)) != nil {
		t.Error("not a map, or one without code")
	}
	if u := MapURL("a()\n//# sourceMappingURL=main.js.map\n"); u != "main.js.map" {
		t.Error(u)
	}
	in := "data:application/json;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(m))
	if u := MapURL("a()\n/*# sourceMappingURL=" + in + " */"); len(Inline(u)) == 0 || len(Sources(Inline(u))) != 2 {
		t.Error("a map inside the script")
	}
}

func TestLateScripts(t *testing.T) {
	for code, want := range map[string][]string{
		`r.u=e=>"static/js/"+e+"."+{179:"ab12cd34",42:"99ff00aa"}[e]+".chunk.js"`:                       {"static/js/179.ab12cd34.chunk.js", "static/js/42.99ff00aa.chunk.js"},
		`r.u=e=>"js/"+({7:"admin"}[e]||e)+"-"+{7:"abc123",9:"def456"}[e]+".js"`:                         {"js/admin-abc123.js", "js/9-def456.js"},
		`r.p="/assets/",r.u=function(e){return e+"."+{1:"aaaa1111"}[e]+".js"}`:                          {"/assets/1.aaaa1111.js"},
		`const f=["assets/Admin-x1.js","assets/Admin.css"];()=>import("./Billing-y2.js");load("z.png")`: {"assets/Admin-x1.js", "./Billing-y2.js"},
	} {
		got := Late(code)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n%q, want %q", code, got, want)
		}
	}
}

func TestChatRolesAreNoPermissions(t *testing.T) {
	n := 0
	for _, x := range Read("a.js", `m=[{role:"user",text:a},{role:"assistant",text:b}];if(u.role==="auditor")x()`) {
		if x.Kind == "role" {
			if n++; x.Text != "auditor" {
				t.Error(x.Text)
			}
		}
	}
	if n != 1 {
		t.Error(n)
	}
}

func TestRequestsBehindARole(t *testing.T) {
	for file, want := range map[string]string{"src/pages/admin/Refunds.tsx": "admin", "static/admin.4f1c.js": "admin", "src/AdminPanel.tsx": "admin", "src/administrator-less.js": "", "src/staffing/x.js": "", "src/badmin.js": "", "src/api/refunds.ts": ""} {
		if got := Read(file, `fetch("/api/ledger")`); len(got) != 1 || got[0].For != want {
			t.Errorf("%s: %+v, want %q", file, got, want)
		}
	}
	far := strings.Repeat("x();", near/4)
	for code, want := range map[string]string{
		`if(user.role==="Auditor"){fetch("/api/ledger")}`:                                   "auditor",
		`const {isAdmin}=useUser();return isAdmin&&<b onClick={()=>fetch("/api/ledger")}/>`: "admin",
		`fetch("/api/ledger");m=[{role:"user"},{role:"assistant"}];if(r.role==="user")x()`:  "",
		`if(e.isAdmin)x();` + far + `fetch("/api/ledger")`:                                  "",
		`12:(e,t,n)=>{if(e.isStaff)x()},13:(e,t,n)=>{fetch("/api/ledger")}`:                 "",
		`if(e.is_staff)x();if(can("refund:create"))fetch("/api/ledger")`:                    "refund:create",
		`<div role="button" onClick={()=>fetch("/api/ledger")}/>;if(el.role==="button")y()`: "",
	} {
		for _, x := range Read("a.js", code) {
			if x.Kind == "call" && x.For != want {
				t.Errorf("%.90s: %q, want %q", code, x.For, want)
			}
		}
	}
}

func TestLinesOfBuiltCode(t *testing.T) {
	code := `var a="x;y";` + strings.Repeat(`function q(e){return e.id+";"+'it\'s;'};`, 60) + "\nshort;" + strings.Repeat(" ", 200) + ";x\nlines;\n" + strings.Repeat("a(1,`${b(\";\")};`),", 200) +
		`document.body.innerHTML=location.hash;` + strings.Repeat("b();", 300)
	got := strings.Split(Lines(code), "\n")
	if strings.Join(got, "") != strings.ReplaceAll(code, "\n", "") {
		t.Fatal("not the same code")
	}
	for _, l := range got {
		if len(l) > 500 || strings.HasPrefix(l, `"+'it`) || strings.HasPrefix(l, "x") {
			t.Errorf("%q", l)
		}
	}
	for _, f := range Read("a.js", code) {
		if f.Kind == "sink" {
			var n int
			if fmt.Sscanf(f.At, "a.js:%d", &n); n < 20 || !strings.Contains(got[n-1], "innerHTML=location.hash") {
				t.Errorf("%s: %q", f.At, got[max(n-1, 0)])
			}
			return
		}
	}
	t.Error("no sink")
}

func TestPrototypePollution(t *testing.T) {
	for name, c := range map[string]struct {
		code string
		want bool
	}{
		"lodash merge of parsed hash": {`const o = JSON.parse(decodeURIComponent(location.hash.slice(1))); _.merge({}, defaults, o);`, true},
		"deepmerge of a parameter":    {`const p = new URLSearchParams(location.search); deepmerge(cfg, JSON.parse(p.get("cfg")));`, true},
		"jquery deep extend":          {`$.extend(true, {}, JSON.parse(location.hash.slice(1)));`, true},
		"jquery shallow extend":       {`$.extend({}, JSON.parse(location.hash.slice(1)));`, false},
		"bare merge":                  {`merge(cfg, JSON.parse(new URLSearchParams(location.search).get("x")));`, true},
		"set with a chosen path":      {`const k = new URLSearchParams(location.search).get("k"); _.set(cfg, k, 1);`, true},
		"setWith a chosen path":       {`setWith(cfg, location.hash.slice(1), 1, Object);`, true},
		"object assign parsed":        {`Object.assign(cfg, JSON.parse(location.hash.slice(1)));`, true},
		"object assign fixed":         {`Object.assign(cfg, {theme: "dark"});`, false},
		"json parse alone":            {`const o = JSON.parse(location.hash.slice(1)); show(o.name);`, false},
		"merge of constants":          {`_.merge({}, {a: 1}, {b: 2});`, false},
		"bracket key chosen":          {`const k = new URLSearchParams(location.search).get("k"); cfg[k] = 1;`, true},
		"bracket key fixed":           {`cfg["theme"] = location.hash;`, false},
		"guarded merge":               {`const o = JSON.parse(location.hash.slice(1)); if ("__proto__" in o) throw 0; _.merge({}, o);`, false},
		"message merged":              {`window.addEventListener("message", (ev) => { _.merge(cfg, ev.data); });`, true},
	} {
		got := strings.Join(texts("sink", Read("acme.test.js", c.code)), "\n")
		if has := strings.Contains(got, "prototype pollution"); has != c.want {
			t.Errorf("%s: pollution lead %v, want %v:\n%s", name, has, c.want, got)
		}
	}
}

func TestSinkTryShapes(t *testing.T) {
	for name, c := range map[string]struct {
		code, param, try string
		hash             bool
	}{
		"html":           {`const p=new URLSearchParams(location.search);box.innerHTML=p.get("msg")`, "msg", "<img src=x onerror={{osm}}>", false},
		"document.write": {`const p=new URLSearchParams(location.search);document.write(p.get("q"))`, "q", "</script><svg onload={{osm}}>", false},
		"code":           {`const p=new URLSearchParams(location.search);eval(p.get("cb"))`, "cb", "{{osm}}", false},
		"address":        {`const p=new URLSearchParams(location.search);location.href=p.get("next")`, "next", "javascript:{{osm}}", false},
		"hash":           {`box.innerHTML=decodeURIComponent(location.hash.slice(1))`, "", "<img src=x onerror={{osm}}>", true},
		"referrer":       {`box.innerHTML=document.referrer`, "", "", false},
	} {
		var got []Find
		for _, f := range Read("a.js", c.code) {
			if f.Kind == "sink" {
				got = append(got, f)
			}
		}
		if len(got) != 1 || got[0].Param != c.param || got[0].Try != c.try || got[0].Hash != c.hash {
			t.Errorf("%s: %+v, want param %q try %q hash %v", name, got, c.param, c.try, c.hash)
		}
	}
}
