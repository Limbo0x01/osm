// The buttons over the graph: the map as a file, and a file taken into the map. The graph itself is graph.js.
const $ = id => document.getElementById(id);
const say = (text, bad) => { $('said').textContent = text; $('said').className = bad ? 'bad' : ''; };
const menu = open => { $('menu').hidden = !open; $('ex').setAttribute('aria-expanded', open); };
// the graph listens on the whole page: a click or a key here is not one for it
for (const e of ['mousedown', 'mouseup', 'click', 'dblclick', 'wheel', 'contextmenu', 'keydown', 'keyup', 'pointerdown', 'touchstart'])
  $('io').addEventListener(e, ev => ev.stopPropagation());
$('ex').onclick = () => menu($('menu').hidden);
$('menu').onclick = e => { if (e.target.tagName === 'A') menu(false); };
$('io').addEventListener('keydown', e => { if (e.key === 'Escape') { menu(false); $('ex').focus(); } });
$('im').onclick = () => $('file').click();
$('file').onchange = async () => {
  const f = $('file').files[0];
  $('file').value = '';
  if (!f) return;
  if (f.size > 16 << 20 && !/\.(xml|burp)$/i.test(f.name)) return say('that map is larger than 16 MB', true);
  say('taking in ' + f.name + ' …');
  try {
    const r = await fetch('import?name=' + encodeURIComponent(f.name), { method: 'POST', body: f });
    say((await r.text()).trim(), !r.ok);
  } catch (e) {
    say('osm did not answer: is it still running?', true);
  }
};

fetch('import').then(r => r.text()).then(t => t && !$('said').textContent && say(t)).catch(() => {}); // what an empty graph is for

// The endpoints of the host that is picked in the graph: asked again while the list is open, so a click on another host shows its own.
let rows = [], host = '', timer = 0;
const list = () => {
  const q = $('q').value.toLowerCase(), shown = rows.filter(r => r.join(' ').toLowerCase().includes(q));
  $('eph').textContent = host ? host + ': ' + rows.length + ' endpoints' : 'Endpoints';
  $('q').hidden = !rows.length;
  $('epn').textContent = !host ? 'Click a host in the graph: its endpoints are listed here.' : !rows.length ? 'Nothing is known of its pages yet.' : shown.length < rows.length ? shown.length + ' match' : '';
  $('epl').replaceChildren(...shown.slice(0, 1000).map(r => {
    const tr = document.createElement('tr');
    r.slice(0, 3).forEach((text, i) => { const td = tr.insertCell(); td.textContent = text; td.className = 'mas'[i]; });
    tr.cells[2].textContent = [r[2], r[3]].filter(Boolean).join(' ');
    return tr;
  }));
};
const load = async () => {
  try {
    const all = (await (await fetch('endpoints')).text()).split('\n'), now = all[0];
    const next = all.slice(1).filter(Boolean).map(l => l.split('\t'));
    if (now === host && next.length === rows.length) return; // as before: the list is not drawn anew under the reader
    host = now, rows = next;
    list();
  } catch (e) { /* osm is gone: the list stays as it was */ }
};
$('ep').onclick = () => {
  const open = $('eps').hidden;
  $('eps').hidden = !open; $('ep').setAttribute('aria-expanded', open);
  clearInterval(timer);
  if (open) { list(); load(); timer = setInterval(load, 1500); }
};
$('q').oninput = list;
