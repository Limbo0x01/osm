"use strict";
// The cards for the mission (tools.Missions in Go has what each one means). panel.js calls missions.list and missions.state.
const missions = (() => {
  const $ = id => document.getElementById(id);
  // 24 x 24, drawn with a line
  const icons = {
    bounty: "M12 3v3M12 18v3M3 12h3M18 12h3M12 6a6 6 0 1 0 0 12 6 6 0 0 0 0-12M12 10.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3",
    ctf: "M5 21V4M5 4h12l-2.5 4L17 12H5",
    pentest: "M4 5h16v14H4zM7.5 9.5l3 2.5-3 2.5M12.5 15H16",
    redteam: "M5 19h3a3 3 0 0 0 3-3V8a3 3 0 0 1 3-3h5M16 2l3 3-3 3M5 17a2 2 0 1 0 0 4 2 2 0 0 0 0-4M14 13l5 5M19 13l-5 5",
    blueteam: "M12 3l8 3v6c0 4.5-3.2 7.6-8 9-4.8-1.4-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-5",
    dfir: "M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13M15.3 15.3L21 21M10.5 7.5v3.3l2.3 1.4",
    malware: "M8.5 9a3.5 3.5 0 0 1 7 0M7 9h10v5a5 5 0 0 1-10 0zM12 9v10M7 12H3.5M20.5 12H17M7.5 16l-3 2.5M16.5 16l3 2.5M7 9L4.5 6.5M17 9l2.5-2.5",
    cloud: "M7 18a4 4 0 0 1-.5-7.97A6 6 0 0 1 18 9.5a4.3 4.3 0 0 1-.5 8.5z",
    osint: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c3 2.5 4 5.5 4 9s-1 6.5-4 9c-3-2.5-4-5.5-4-9s1-6.5 4-9",
    ad: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
  };
  const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
  function icon(id) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"), path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    path.setAttribute("d", icons[id] ?? "M5 5h14v14H5z");
    svg.append(path);
    return svg;
  }
  let all = [], now = {}, forOsm = false; // forOsm: osm waits for the answer, so the cards came up by themselves
  const box = $("missions"), cards = $("cards"), picked = () => cards.querySelector("input:checked")?.value;

  function about() {
    const m = all.find(m => m.ID === picked());
    $("continue").disabled = !m;
    const line = (name, text) => text ? [el("p", {}, el("b", {}, name + " "), text)] : [];
    $("about").replaceChildren(...(m ? [...line("Covers", m.Covers), ...line("Playbooks first", m.Books), ...line("Not in osm", m.Lacks)] : [el("p", { className: "dim" }, "Pick a mission to see what osm has for it.")]));
  }
  function open() {
    for (const i of cards.querySelectorAll("input")) i.checked = i.value === now.Mission;
    $("always").checked = false;
    $("askagain").hidden = !now.Startup || now.Choosing; // a command: osm takes none while it asks
    $("leave").textContent = now.Choosing ? "Use the console" : "Close";
    about();
    if (!box.open) box.showModal();
    (cards.querySelector("input:checked") ?? cards.querySelector("input"))?.focus();
  }
  cards.addEventListener("change", about);
  cards.addEventListener("keydown", e => { // left and right come with the browser; up and down go by rows
    const by = { ArrowUp: -1, ArrowDown: 1 }[e.key], is = [...cards.querySelectorAll("input")], at = is.indexOf(document.activeElement);
    if (!by || at < 0) return;
    e.preventDefault();
    const to = is[at + by * getComputedStyle(cards).gridTemplateColumns.split(" ").length];
    if (to) { to.focus(); to.click(); }
  });
  box.querySelector("form").onsubmit = e => {
    e.preventDefault();
    if (!picked()) return;
    box.close();
    send({ Mission: picked(), Always: $("always").checked });
  };
  $("leave").onclick = () => box.close();
  $("askagain").onclick = () => { box.close(); run("/mission default off"); };
  $("mission").onclick = open;
  box.addEventListener("close", () => $("keys").focus());

  return {
    list(ms) {
      all = ms;
      cards.replaceChildren(...ms.map(m => el("label", { className: "card" }, el("input", { type: "radio", name: "mission", value: m.ID }), icon(m.ID), el("b", {}, m.Name), el("span", {}, m.About))));
    },
    state(s) {
      now = s;
      const m = all.find(m => m.ID === s.Mission);
      $("mission").textContent = "Mission: " + (m?.Name ?? "none");
      if (s.Choosing && !forOsm) open();
      else if (!s.Choosing && forOsm && box.open) box.close(); // answered in the terminal
      forOsm = s.Choosing;
    },
  };
})();
