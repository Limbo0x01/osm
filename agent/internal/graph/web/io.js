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
