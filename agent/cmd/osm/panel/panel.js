"use strict";
// osm's panel. Everything shown here comes from osm, a model or a target: it goes in as text, never as HTML.
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };

// What the user does goes out one after the other: keys may not overtake each other.
const out = [];
let sending = false;
async function send(what) {
  out.push(what);
  if (sending) return;
  sending = true;
  while (out.length) {
    const a = out.shift();
    while (a.Keys && a.Keys !== "\x1b" && out[0]?.Keys && out[0].Keys !== "\x1b") a.Keys += out.shift().Keys; // Esc goes alone, or it is Alt
    try {
      const r = await fetch("do", { method: "POST", body: JSON.stringify(a) });
      note(r.ok ? "" : await r.text());
    } catch { $("lost").hidden = false; }
  }
  sending = false;
}
const note = text => { $("note").textContent = text; $("note").hidden = !text; };
const run = line => { send({ Run: line }); keys.focus(); };
const put = line => { send({ Put: line }); keys.focus(); };

// How the user wants the page to look. In a cookie: the next page has another port, and what localStorage keeps goes with the port.
const look = { simple: false, size: 100, side: 0, map: 0, shut: [] };
try { // whatever else runs on this computer can write that cookie: only take what makes sense
  const was = JSON.parse(decodeURIComponent(/(?:^|; )osm-look=([^;]*)/.exec(document.cookie)[1]));
  const within = (v, low, high, or) => v >= low && v <= high ? +v : or;
  Object.assign(look, { simple: was.simple === true, size: within(was.size, 70, 180, 100), side: within(was.side, 12, 70, 0), map: within(was.map, 10, 85, 0), shut: was.shut.filter(n => typeof n === "string") });
} catch { /* none yet */ }
const keep = () => { document.cookie = "osm-look=" + encodeURIComponent(JSON.stringify(look)) + "; path=/; max-age=31536000; SameSite=Strict"; };
function dress() {
  const root = document.documentElement;
  root.classList.toggle("simple", look.simple);
  $("simple").ariaPressed = String(look.simple);
  root.style.fontSize = look.size + "%";
  for (const [name, percent] of [["--side", look.side], ["--map", look.map]]) percent ? root.style.setProperty(name, percent + (name === "--side" ? "vw" : "%")) : root.style.removeProperty(name);
}
const change = (what, value) => { look[what] = value; dress(); keep(); };
$("simple").onclick = () => change("simple", !look.simple);
$("less").onclick = () => change("size", Math.max(70, look.size - 10));
$("more").onclick = () => change("size", Math.min(180, look.size + 10));
// A bar between two parts: drag it, or use the arrow keys. at: the share of the page that a pointer there asks for.
function bar(id, what, low, high, now, at, keysOf) {
  const b = $(id), set = v => change(what, Math.round(Math.min(high, Math.max(low, v)) * 10) / 10);
  b.onpointerdown = e => { e.preventDefault(); b.setPointerCapture(e.pointerId); document.body.classList.add("dragging"); };
  b.onpointermove = e => { if (b.hasPointerCapture(e.pointerId)) set(at(e)); };
  b.onlostpointercapture = () => document.body.classList.remove("dragging");
  b.ondblclick = () => change(what, 0);
  b.onfocus = b.onkeyup = () => { b.ariaValueNow = Math.round(now()); b.ariaValueMin = low; b.ariaValueMax = high; };
  b.onkeydown = e => { const d = keysOf[e.key]; if (d) { e.preventDefault(); set(now() + d); } };
}
const main = document.querySelector("main"), side = document.querySelector("aside");
bar("down", "side", 12, 70, () => side.offsetWidth * 100 / innerWidth, e => (innerWidth - e.clientX) * 100 / innerWidth, { ArrowLeft: 2, ArrowRight: -2 });
bar("across", "map", 10, 85, () => $("map").offsetHeight * 100 / main.offsetHeight, e => (e.clientY - $("map").getBoundingClientRect().top) * 100 / main.offsetHeight, { ArrowUp: -4, ArrowDown: 4 });
dress();

// The console: osm's own screen, and its keyboard.
const keys = $("keys"), hist = $("hist"), box = $("console");
const named = { Enter: "\r", Escape: "\x1b", Backspace: "\x7f", Tab: "\t", ArrowUp: "\x1b[A", ArrowDown: "\x1b[B", ArrowRight: "\x1b[C", ArrowLeft: "\x1b[D", Home: "\x1b[H", End: "\x1b[F", Delete: "\x1b[3~" };
keys.addEventListener("keydown", e => {
  if (e.isComposing || e.metaKey) return;
  let k = named[e.key];
  if (e.key === "Tab" && e.shiftKey) return;
  if (e.key === "Enter" && e.altKey) k = "\x1b\r";
  if (e.ctrlKey && !e.altKey && /^[abceouw]$/.test(e.key) && !(e.key === "c" && String(getSelection()))) k = String.fromCharCode(e.key.charCodeAt(0) & 31);
  else if (e.ctrlKey && !e.altKey) return;
  if (e.key === "PageUp" || e.key === "PageDown") { hist.scrollBy(0, (e.key === "PageUp" ? -.9 : .9) * hist.clientHeight); k = ""; }
  if (k === undefined) return;
  e.preventDefault();
  if (k) send({ Keys: k });
});
const typed = () => { if (keys.value) send({ Keys: keys.value.replace(/[\x00-\x1f]/g, "") }); keys.value = ""; };
keys.addEventListener("input", e => { if (!e.isComposing) typed(); });
keys.addEventListener("compositionend", typed);
keys.addEventListener("paste", e => {
  e.preventDefault();
  const text = e.clipboardData.getData("text").replace(/\x1b/g, "");
  if (text) send({ Keys: "\x1b[200~" + text + "\x1b[201~" });
});
box.addEventListener("click", e => {
  if (String(getSelection())) return;
  const line = e.target.closest("#hist > .more");
  if (line) send({ Open: [...hist.children].indexOf(line) });
  keys.focus({ preventScroll: true });
});

// paint shows a line with its colors.
function paint(div, line) {
  div.textContent = "";
  let on = [], at = 0;
  const put = text => { if (text) div.append(on.length ? el("span", { className: on.map(n => "s" + n).join(" ") }, text) : text); };
  for (const m of line.matchAll(/\x1b\[([\d;]*)m/g)) {
    put(line.slice(at, m.index));
    at = m.index + m[0].length;
    for (const n of m[1].split(";").map(Number)) on = n ? [...on, n] : [];
  }
  put(line.slice(at));
  div.classList.toggle("more", /^\s*(●|▴)|▴/.test(div.textContent));
  return div;
}
let follow = true, was = 0; // until the user scrolls up
const tail = () => { if (follow) hist.scrollTop = hist.scrollHeight; };
hist.addEventListener("scroll", () => { // our own scrolling only goes down, and more lines may have come since
  if (hist.scrollHeight - hist.scrollTop - hist.clientHeight < 60) follow = true;
  else if (hist.scrollTop < was) follow = false;
  was = hist.scrollTop;
});
new ResizeObserver(tail).observe(hist);
function screen(s) {
  if (s.Drop < 0) hist.textContent = "";
  for (let i = 0; i < s.Drop; i++) hist.children[s.At].remove();
  if (s.Lines?.length) {
    const f = document.createDocumentFragment();
    for (const l of s.Lines) f.append(paint(el("div"), l));
    hist.insertBefore(f, hist.children[s.At] ?? null);
  }
  $("block").replaceChildren(...(s.Block ?? []).map(l => paint(el("div"), l)));
  const row = $("block").children[s.Row];
  if (row && s.Col) row.append(el("i", { id: "cursor", style: `left:${s.Col}ch` }));
  tail();
}

// What stands around it. A part is drawn anew only when it changed, never under a pressed mouse button, and keeps the focus.
let down = false, waiting = {};
const shown = {};
addEventListener("pointerdown", () => { down = true; }, true);
for (const up of ["pointerup", "pointercancel", "blur"]) addEventListener(up, () => { down = false; setTimeout(() => { const w = waiting; waiting = {}; for (const id in w) part(id, ...w[id]); }); }, true);
function part(id, data, draw) {
  const now = JSON.stringify(data);
  if (shown[id] === now) return;
  if (down) { waiting[id] = [data, draw]; return; }
  shown[id] = now;
  const at = $(id).contains(document.activeElement) ? [...$(id).querySelectorAll("button,select")].indexOf(document.activeElement) : -1;
  $(id).replaceChildren(...draw(data));
  if (at >= 0) $(id).querySelectorAll("button,select")[at]?.focus();
}
const button = (text, click, className = "") => el("button", { textContent: text, onclick: click, className });
const head = (text, ...buttons) => {
  const name = text.replace(/ on .*/, ""), title = el("button", { className: "fold", title: "fold", onclick: () => {
    const shut = look.shut.includes(name);
    look.shut = shut ? look.shut.filter(n => n !== name) : [...look.shut, name];
    title.ariaExpanded = String(shut);
    keep();
  } }, text);
  title.ariaExpanded = String(!look.shut.includes(name));
  return el("h2", {}, title, ...buttons);
};
const list = (items, row, none) => items?.length ? el("ul", {}, ...items.map(row)) : el("p", { className: "dim" }, none);
const item = (text, small, ...rest) => el("li", {}, el("div", {}, text, small ? el("small", {}, small) : ""), ...rest);

const kilo = n => n < 1000 ? String(n) : (n / 1000).toFixed(1) + "k";
function choose(id, options, now) {
  part(id, [options, now], () => options.map(o => el("option", { value: o, textContent: o, selected: o === now })));
}
let commands = [], state = {};
const options = label => { const m = /^\[([^\]]*)\]/.exec(commands.find(c => c.Label === label)?.Detail ?? ""); return m ? m[1].split("|").map(o => o.trim()) : []; };
$("mode").onchange = e => { run("/mode " + e.target.value); e.target.value = state.Mode; };
$("think").onchange = e => { run("/think " + e.target.value); e.target.value = state.Think; };
$("workspace").onchange = e => { const v = e.target.value; e.target.value = state.Workspace; v ? run("/workspace " + v) : put("/workspace new "); };
$("model").onclick = () => run("/models");
$("stop").onclick = () => { send({ Keys: "\x1b" }); keys.focus(); };

function update(s) {
  if (!s) return;
  state = s;
  missions.state(s);
  $("version").textContent = "osm " + s.Version;
  $("model").textContent = s.Model || "pick a model";
  choose("mode", options("/mode"), s.Mode);
  choose("think", options("/think"), s.Think);
  part("workspace", [s.Workspaces, s.Workspace], () => [...(s.Workspaces ?? []), ""].map(o => el("option", { value: o, textContent: o || "new…", selected: o === s.Workspace })));
  if (!s.Workspace) $("workspace").selectedIndex = -1;
  $("busy").textContent = s.Busy;
  $("stop").hidden = !s.Busy;
  $("queued").hidden = !s.Queued;
  part("queued", s.Queued, q => q ? [`then: ${q.length > 60 ? q.slice(0, 60) + "…" : q} `, button("Cancel", () => { send({ Keys: "\x7f" }); keys.focus(); })] : []);
  $("usage").textContent = (s.Window ? `context ${Math.round(s.Used * 100 / s.Window)}% of ${kilo(s.Window)} · ` : "") + `${kilo(s.In)} tokens in, ${kilo(s.Out)} out`;
  document.title = (s.Question ? "● osm asks" : s.Busy ? "… osm" : "osm") + (s.Target ? " · " + s.Target : "");

  if ($("graph").dataset.of !== s.Target) {
    $("graph").dataset.of = s.Target;
    $("map").hidden = $("across").hidden = !s.Target;
    if (s.Target) $("graph").src = "graph/?" + Date.now(); // another map at the same address
    else $("graph").removeAttribute("src");
  }

  const q = s.Question;
  $("question").hidden = !q;
  part("question", q, () => {
    if (!q) return [];
    const bs = q.Choices.map(c => button(c.Label, () => { send(q.ID ? { Answer: c.Key, Ask: q.ID } : { Keys: c.Key }); keys.focus(); }, { y: "good", n: "bad" }[c.Key] ?? ""));
    for (const b of bs) b.disabled = true; // it may have come up under a click that meant something else
    setTimeout(() => { for (const b of bs) b.disabled = false; }, 700);
    return [...(q.ID ? [el("b", {}, "osm asks before it runs " + q.Tool), el("pre", {}, q.Text)] : [el("p", {}, q.Text)]), ...bs];
  });

  part("findings", s.Findings, fs => [head("Findings", button("Report", () => run("/report")), button("Write-up", () => run("/writeup"))),
    list(fs, f => item(el("span", { className: f.OK ? "ok" : "no" }, (f.OK ? "✓ " : "✗ ") + f.Claim), f.Reason, f.Proof ? button("Evidence", () => proof(f.Proof)) : ""), "Nothing yet. What osm proves shows here with its evidence, what it can't prove with the reason.")]);
  part("work", [s.Helpers, s.Jobs], ([hs, js]) => !hs?.length && !js?.length ? [] : [head("Helpers and jobs"), el("ul", {},
    ...(hs ?? []).map(h => item(`${h.ID} ${h.Name}`, h.State, button("Look", () => run("/agents " + h.ID)), h.Running ? button("Stop", () => run("/agents stop " + h.ID), "bad") : "")),
    ...(js ?? []).map(j => item(`job ${j.ID}: ${j.Name}`, j.State, j.Running ? button("Stop", () => run("/jobs stop " + j.ID), "bad") : "")))]);
  part("tasks", s.Tasks, ts => ts?.length ? [head("Tasks"), list(ts, t => item((t.done ? "☑ " : "☐ ") + t.text))] : []);
  part("scope", s.Scope, scope => {
    const here = (scope ?? []).every(h => /^(127\.|::1|localhost$)/.test(h));
    return [head("Scope", here ? button("Set scope", () => put("/scope "), "good") : button("Change", () => put("/scope " + scope.join(" ")))),
      here ? el("p", { className: "dim" }, "osm may touch only this computer so far. Set the domains that you may test.")
        : list(scope, h => item(h, "", /^(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z][a-z0-9-]*$/i.test(h) ? button("Hunt", () => put("/fast-hunt " + h.replace(/^\*\./, "")), "good") : ""))];
  });
  part("rules", s.Rules, rules => [head("Rules", button("Add", () => put("/rules "))), list(rules, r => item(r), "none. Many programs ask for a header or a rate")]);
  part("accounts", s.Accounts, accounts => [head("Test accounts", button("Add", () => put("/accounts add "))), list(accounts, a => item(a), "none. Two of them prove access bugs")]);
  part("files", s.Files, fs => fs?.length ? [head("Files"), list(fs, f => item(f))] : []);
}
async function proof(id) {
  const r = await fetch("evidence?id=" + encodeURIComponent(id)).catch(() => null);
  const x = r?.ok ? await r.json() : { Tool: id, Input: "osm has it no more", Out: "" };
  $("tool").textContent = `${id}: ${x.Tool}`;
  $("input").textContent = x.Input;
  $("output").textContent = x.Out;
  $("proof").showModal();
}
const next = n => part("next", n, () => [head(n.On ? "Next steps on " + n.On : "Next steps"),
  list(n.Steps, s => item(s.Task, s.Why, button("Start", () => { send({ Start: s.Do }); keys.focus(); }, "good")), n.On ? "Nothing stands out here." : "They come from a target's map: set a scope, or start with /recon.")]);
const targets = ts => part("targets", ts, () => [head("Targets", button("Recon", () => put("/recon "))),
  list(ts, t => item(t.Label, t.Detail, button("Map", () => { if (state.Target !== t.Value) run("/graph " + t.Value); })), "None yet: /recon maps what belongs to one.")]);

// All commands, from the list that the terminal uses.
function palette() {
  $("list").replaceChildren(...commands.filter(c => (c.Label + " " + c.Detail).toLowerCase().includes($("search").value.toLowerCase())).map(c => {
    const take = line => () => { $("palette").close(); put(line); };
    const opts = options(c.Label);
    return el("div", {}, el("button", { className: "name", textContent: c.Label, onclick: take(c.Label) }),
      ...opts.filter(o => /^[a-z]/.test(o)).map(o => { const w = /^[a-z]+( [a-z]+\b)*/.exec(o)[0]; return button(o, take(`${c.Label} ${w}${w === o ? "" : " "}`)); }),
      el("div", {}, c.Detail.replace(/^\[[^\]]*\]\s*/, "")), el("small", { className: "dim" }, c.Example ?? ""));
  }));
}
$("search").oninput = palette;
$("search").onkeydown = e => { if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); $("list").querySelector(".name")?.click(); } };
$("all").onclick = () => { $("search").value = ""; palette(); $("palette").showModal(); };
addEventListener("keydown", e => { if (e.ctrlKey && e.key === "k" && !document.querySelector("dialog[open]")) { e.preventDefault(); $("all").click(); } });

const from = new EventSource("events");
const on = (event, f) => from.addEventListener(event, e => f(JSON.parse(e.data)));
on("commands", c => { commands = c; });
on("missions", missions.list);
on("screen", screen);
on("state", update);
on("next", next);
on("targets", targets);
from.onopen = () => { $("lost").hidden = true; };
from.onerror = () => { $("lost").hidden = false; };
keys.focus();
