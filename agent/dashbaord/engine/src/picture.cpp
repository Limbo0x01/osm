#include "picture.hpp"

#include <unistd.h>

#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

Shown Edits::shown(const Graph& g, const Layout& l, const Marks& marks) const {
    Shown s;
    s.how = how;
    const u32 n = u32(l.at.size());
    for (auto& [id, to] : moved) // farther than a move can go (see edit): it was made in a layout that was far too wide
        if (u32 r = g.find(id); r < n && std::hypot(to.first, to.second) <= 23 * l.extent) s.moved.push_back({r, to});
    if (!marks.empty()) {
        s.mark.resize(n);
        for (auto& [id, bits] : marks) if (u32 r = g.find(id); r < n) { s.mark[r] = bits.bits; if (bits.runs != Runs{}) s.runs[r] = bits.runs; }
    }
    if (hidden.empty() && deleted.empty() && !focus && !(how & kOnly)) return s;
    // With a node goes what hangs on it. 1: hidden, 2: out of focus, 3: deleted.
    s.off.resize(n);
    for (u64 id : hidden) if (u32 r = g.find(id); r < n) s.off[r] = 1;
    for (u64 id : deleted) if (u32 r = g.find(id); r < n) s.off[r] = 3;
    for (u32 i : l.order) if (u32 p = l.up[i]; p != kNone) s.off[i] = std::max(s.off[i], s.off[p]);
    if (u32 r = focus ? g.find(focus) : kNone; r < n && !s.off[r]) {
        s.focus = 1;
        std::vector<char> keep(n);
        keep[r] = 1;
        for (u32 i : l.order) if (u32 p = l.up[i]; p != kNone && keep[p]) keep[i] = 1;
        for (bool in : {false, true}) g.each_edge(r, in, [&](u32, u32 o) { if (o < n) keep[o] = 1; return true; });
        for (u32 i = 0; i < n; i++) if (!keep[i] && !s.off[i]) s.off[i] = 2;
    }
    if (how & kOnly) { // 1: wanted, -1: not, 0: as what it hangs on
        std::vector<signed char> keep(n);
        bool any = false;
        for (u32 i : l.order) {
            const std::string& type = l.types[l.type[i]];
            const u8 m = s.mark.empty() ? 0 : s.mark[i];
            int want = 0;
            if (how & kFindings) want = l.cats[l.type[i]] == "security" ? 1 : -1;
            else if (how & kNews) want = m & kNew ? 1 : -1;
            else if (m & (how & kAlive ? kLives : kInScope)) want = 1;
            else if (type == "domain" || type == "subdomain") want = -1;
            if (s.off[i]) want = -1;
            any |= want > 0;
            const u32 p = l.up[i];
            keep[i] = want ? static_cast<signed char>(want) : p != kNone && keep[p] > 0 ? 1 : -1;
        }
        for (size_t k = l.order.size(); k--;) // the way to them
            if (u32 i = l.order[k], p = l.up[i]; keep[i] > 0 && p != kNone) keep[p] = 1;
        if (!any) s.how |= kNothing;
        else for (u32 i = 0; i < n; i++) if (keep[i] < 0 && !s.off[i]) s.off[i] = 2;
    }
    s.hidden = u32(std::count_if(s.off.begin(), s.off.end(), [](u8 o) { return o == 1 || o == 2; }));
    return s;
}

static double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

std::string compose(const Graph& g, const View& v, const Ask& a, const Live& doing, const Found& found) {
    if (!std::isfinite(a.x + a.y + a.scale + a.pixels + a.px + a.py) || a.scale <= 0 || a.w < 1 || a.h < 1 || a.w > 16384 || a.h > 16384)
        throw std::invalid_argument("that is no view");
    SceneHead h{kSceneMagic};
    const u64 version = v.version + doing.count; // both only grow, so no two pictures share it
    h.version = version, h.nodes = u32(v.spot.size()), h.edges = g.edges();
    h.x = a.x, h.y = a.y, h.scale = a.scale, h.extent = v.extent, h.unit = v.unit() / v.k;
    h.hidden = v.hidden, h.focus = v.focus, h.cx = v.cx, h.cy = v.cy, h.still = doing.still, h.pixel = doing.pixel, h.how = v.how, h.found = u32(found.at.size());
    for (u32 i : v.fresh) (v.mark_of(v.row[i]) & kMissing ? h.missing : h.fresh)++;
    auto bytes = [](std::string& s, const auto& items) { s.append(reinterpret_cast<const char*>(items.data()), items.size() * sizeof items[0]); };
    std::string out;
    if (a.flags & kIfNew && a.version == version) {
        h.same = 1;
        out.append(reinterpret_cast<const char*>(&h), sizeof h);
        return out;
    }
    const double t = now();
    const Camera c{a.x * v.k + .5, a.y * v.k + .5, a.scale / v.k, a.w, a.h, a.ui ? float(std::clamp(a.ui, 50u, 800u)) / 100 : 1.f};
    Scene s = v.compose(g, c, std::clamp(a.pixels, 0., 5e7));
    auto px = [&](float p, double middle) { return float((double(p) - middle) * c.scale); };
    auto move = [&](Line l) { return Line{px(l.x0, c.x), px(l.y0, c.y), px(l.x1, c.x), px(l.y1, c.y), l.c0, l.c1}; };

    int l = v.level_for(c.scale * (a.flags & kCoarse ? .5 : 1));
    auto runs = v.runs(View::kLevels, c, View::kGrow);
    size_t near = 0;
    for (auto r : runs) near += r.to - r.from;
    if (near <= 5000) l = View::kLevels; // so few that every computer draws each of them
    else if (l != View::kLevels) runs = v.runs(l, c, View::kGrow);
    std::vector<Spot> spots;
    size_t n = 0;
    for (auto r : runs) n += r.to - r.from;
    spots.reserve(n);
    for (auto r : runs)
        for (u32 i = r.from; i < r.to; i++) {
            const Spot& p = v.spots(l)[i];
            spots.push_back({px(p.x, c.x), px(p.y, c.y), float(p.r * c.scale), p.color});
        }
    for (auto& x : s.lines) x = move(x);
    // Around what is new, and around matches, lies a ring: a larger disc behind the node.
    const double wide = c.w * (.5 + View::kGrow), high = c.h * (.5 + View::kGrow);
    std::vector<Spot> back;
    auto ring = [&](const std::vector<u32>& at, bool again, auto&& color, float wider = 3.5f) {
        size_t n = 0;
        for (u32 i : at) {
            const Spot& p = v.spot[i];
            const float x = px(p.x, c.x), y = px(p.y, c.y), r = float(p.r * c.scale);
            if (std::abs(x) > wide || std::abs(y) > high) continue;
            if (n++ == 4096) break;
            back.push_back({x, y, std::clamp(r, 2.6f * c.ui, 24 * c.ui) + wider * c.ui, color(i)});
            if (again) spots.push_back({x, y, r, p.color});
        }
    };
    if (l == View::kLevels) { // from afar a ring around each would hide the others. What went since the last visit has its own, below
        std::vector<u32> old;
        for (u32 i : v.dead) if (const u16 m = v.mark_of(v.row[i]); !(m & kNew && m & kMissing)) old.push_back(i);
        ring(old, false, [](u32) { return View::rgb(0xcbd5e1, 235); }, 2);
    }
    ring(v.fresh, false, [&](u32 i) { return View::rgb(v.mark_of(v.row[i]) & kMissing ? 0xfb923c : 0xbef264, 170); });
    if (!found.at.empty()) {
        auto dim = [](u32& k) { k = (k & 0xffffff) | (k >> 24) * 90 / 255 << 24; };
        for (auto* l : {&spots, &back}) for (auto& x : *l) dim(x.color);
        for (auto& x : s.lines) dim(x.c0), dim(x.c1);
        ring(found.at, true, [](u32) { return View::rgb(0xffffff, 210); });
        double x0 = 1, x1 = 0, y0 = 1, y1 = 0;
        for (u32 i : found.at) x0 = std::min(x0, double(v.spot[i].x)), x1 = std::max(x1, double(v.spot[i].x)), y0 = std::min(y0, double(v.spot[i].y)), y1 = std::max(y1, double(v.spot[i].y));
        h.fx = ((x0 + x1) / 2 - .5) / v.k, h.fy = ((y0 + y1) / 2 - .5) / v.k, h.freach = std::max(30., std::hypot(x1 - x0, y1 - y0) / 2 / v.k * 1.15 + 4);
    }

    spots.insert(spots.begin(), back.begin(), back.end()), h.rings = u32(back.size());

    std::vector<Word> words;
    std::string text;
    auto word = [&](float x, float y, float r, std::string_view t, bool dim = false) { words.push_back({x, y, r, u32(t.size()) & 0x7fffffff, dim}), text += t; };
    std::vector<Line> links;
    u32 at = kNone;
    if (a.flags & kPick) at = v.pick(c, (a.px - a.x) * a.scale + a.w / 2., (a.py - a.y) * a.scale + a.h / 2.);
    else if (u32 row = a.picked ? g.find(a.picked) : kNone; row < v.rank.size()) at = v.rank[row];
    if (a.flags & kNext && !found.at.empty()) {
        auto it = at == kNone ? found.at.end() : std::upper_bound(found.at.begin(), found.at.end(), at);
        at = it == found.at.end() ? found.at.front() : *it;
    }
    if (at != kNone) {
        const u32 row = v.row[at];
        const Spot& p = v.spot[at];
        h.picked = g.id[row], h.picked_color = p.color;
        h.picked_x = px(p.x, c.x), h.picked_y = px(p.y, c.y), h.picked_r = float(p.r * c.scale);
        u32 all = 0;
        for (bool in : {false, true})
            g.each_edge(row, in, [&](u32 e, u32 o) {
                if (!v.has(o)) return true;
                const Spot& q = v.spot[v.rank[o]];
                u32 al = g.eprov[e].state() == State::Observed ? 0xe0000000 : 0x70000000;
                if (links.size() < 4000) links.push_back(move({p.x, p.y, q.x, q.y, (p.color & 0xffffff) | al, (q.color & 0xffffff) | al}));
                return ++all < 1000000;
            });
        if (links.size() > 40) { // or a hub is one white blot
            const float dim = std::max(.2f, std::sqrt(40 / float(links.size())));
            for (auto& x : links) for (u32* c : {&x.c0, &x.c1}) *c = (*c & 0xffffff) | u32(float(*c >> 24) * dim) << 24;
        }
        static const char *states[] = {"observed", "inferred", "hypothesis", "?"}, *status[] = {"", "removed, ", "refuted, ", ""};
        const Prov& w = g.nprov[row];
        word(0, 0, 0, g.value(row));
        word(0, 0, 0, g.types.names[g.type[row]] + ", " + status[int(w.status())] + states[int(w.state())] + " " + std::to_string(w.conf) + "%");
        word(0, 0, 0, "from " + g.sources.names[w.source] + ", " + std::to_string(all) + (all == 1 ? " link" : " links"));
        const u16 m = v.mark_of(row);
        const std::string& type = g.types.names[g.type[row]];
        std::string says;
        auto say = [&](bool is, const char* what) { if (is) says += (says.empty() ? "" : ", ") + std::string(what); };
        say(m & kNew && !(m & kMissing), "new"), say(m & kMissing, "no longer there"), say(m & kDead && !(m & kMissing), "not responding"), say(m & kLives, "live"), say(m & kOutside, "not in the scope");
        if (m && View::is_host(type)) say(true, m & kFinding ? "has a finding" : m & kTested ? "tested, nothing proven" : m & kLooked ? "looked at, not tested" : "untouched");
        word(0, 0, 0, says);
        says.clear();
        if (auto r = v.software.find(row); r != v.software.end()) {
            auto& x = r->second;
            say(!x.os.empty(), x.os.c_str()), say(!x.guard.empty(), ("behind " + x.guard).c_str()), say(!x.tech.empty(), ("runs " + x.tech).c_str());
        }
        word(0, 0, 0, says);
        const u8 on = type == "domain" ? kOnDomain : type == "subdomain" ? kOnSub : type == "ip" ? kOnIP : type == "url" ? kOnUrl : type == "port" ? kOnPort : type == "security_finding" ? kOnBug : 0;
        if (doing.heard) for (auto& j : kJobs) if (j.on & on && (j.quiet || (!(m & kOutside) && w.status() != Status::Refuted))) h.can |= j.what;
    }
    std::vector<Spot> live;
    std::vector<u32> at_work;
    for (auto& [type, value] : doing.nodes) {
        const u32 ty = g.types.find(type), row = ty == kNone ? kNone : g.find(ty, value);
        if (!v.has(row)) continue; // hidden, or the next picture has it
        const Spot& p = v.spot[v.rank[row]];
        live.push_back({px(p.x, c.x), px(p.y, c.y), float(p.r * c.scale), p.color}), at_work.push_back(v.rank[row]);
    }
    for (auto& x : doing.news) word(0, 0, 0, x);
    // A node's name, after a tab what stands before it, or else runs on it, and after another its system.
    auto name = [&](u32 rank, size_t most) {
        std::string s(g.value(v.row[rank]).substr(0, most));
        if (auto r = v.software.find(v.row[rank]); r != v.software.end()) {
            const std::string& x = r->second.guard.empty() ? r->second.tech : r->second.guard;
            s += "\t" + (x.size() > 24 ? x.substr(0, 22) + ".." : x);
            if (!r->second.os.empty()) s += "\t" + r->second.os;
        }
        return s;
    };
    for (size_t i = 0; i < live.size(); i++) word(live[i].x, live[i].y, live[i].r, name(at_work[i], 64)); // always named
    std::vector<std::pair<float, float>> named; // matches come before other names, but none over another
    size_t looked = 0;
    for (u32 i : found.at) {
        const Spot& p = v.spot[i];
        const float x = px(p.x, c.x), y = px(p.y, c.y);
        if (std::abs(x) > c.w / 2. || std::abs(y) > c.h / 2. || std::find(at_work.begin(), at_work.end(), i) != at_work.end()) continue;
        if (named.size() == 40 || ++looked > 5000) break;
        if (std::any_of(named.begin(), named.end(), [&](auto& o) { return std::abs(o.first - x) < 190 * c.ui && std::abs(o.second - y) < 17 * c.ui; })) continue;
        named.push_back({x, y});
        word(x, y, float(p.r * c.scale), name(i, 48)), at_work.push_back(i);
    }
    if (!found.at.empty()) s.labels.clear();
    std::erase_if(s.labels, [&](auto& q) { return std::find(at_work.begin(), at_work.end(), q.rank) != at_work.end(); });
    struct Box { float x, y, half; };
    std::vector<Box> taken; // the larger clusters come first, and no name lies on another
    for (auto& q : s.labels) {
        const std::string n = name(q.rank, 32);
        const float r = float(q.r * c.scale);
        const Box b{px(q.x, c.x), px(q.y, c.y) + std::clamp(r, c.ui, 30 * c.ui), float(n.size()) * 3.7f * c.ui};
        if (std::any_of(taken.begin(), taken.end(), [&](auto& o) { return std::abs(o.x - b.x) < o.half + b.half && std::abs(o.y - b.y) < 16 * c.ui; })) continue;
        taken.push_back(b);
        word(b.x, px(q.y, c.y), r, n, v.spot[q.rank].color == View::kGone);
    }

    h.spots = u32(spots.size()), h.lines = u32(s.lines.size()), h.links = u32(links.size()), h.words = u32(words.size()), h.text = u32(text.size());
    h.live = u32(live.size()), h.news = u32(doing.news.size());
    h.ms = float((now() - t) * 1000);
    out.reserve(sizeof h + spots.size() * sizeof(Spot) + live.size() * sizeof(Spot) + (s.lines.size() + links.size()) * sizeof(Line) + words.size() * sizeof(Word) + text.size());
    out.append(reinterpret_cast<const char*>(&h), sizeof h);
    bytes(out, spots), bytes(out, s.lines), bytes(out, links), bytes(out, live), bytes(out, words);
    return out += text;
}

Picture::~Picture() {
    if (t_.joinable()) t_.join();
    save(), save_edits();
}

void Picture::save() {
    if (saved_) return;
    layout_.save(file_, store_.read([&](const Graph& g) { return g.id[layout_.at.size() - 1]; }));
    saved_ = true, saved_at_ = now();
}

// shortcut: places are kept, but the sorted arrays of a View are made anew: 0.4 s for a million nodes, on another thread
// and at most a sixth of the time. Merge them if live graphs get much larger.
std::shared_ptr<const View> Picture::build(u64& at, const Edits& e, const Marks& marks, std::vector<Alone>& alone) {
    std::vector<Shown> only;
    Shown s = store_.read([&](const Graph& g) {
        at = store_.log_size();
        if (layout_.at.empty()) layout_.load(file_, g);
        saved_ &= layout_.at.size() == g.nodes();
        layout_.update(g);
        for (auto& a : alone) {
            Edits one = e;
            one.focus = a.id, one.how &= kWork, one.hidden.clear();
            only.push_back(one.shown(g, layout_, marks));
        }
        return e.shown(g, layout_, marks);
    });
    static std::atomic<u64> made = u64(std::chrono::system_clock::now().time_since_epoch() / std::chrono::microseconds(1)); // a viewer may have seen an earlier engine
    auto make = [&](const Shown& s) {
        auto v = std::make_shared<View>();
        v->build(layout_, s), v->version = ++made;
        return v;
    };
    for (size_t i = 0; i < alone.size(); i++) alone[i].view = only[i].focus ? make(only[i]) : nullptr;
    auto v = make(s); // the last: who comes back to it from one node sees a higher version
    if (now() - saved_at_ > 10) save();
    return v;
}

void Picture::live(const void* from, std::string_view lines) {
    Live n;
    while (!lines.empty()) {
        auto l = lines.substr(0, lines.find('\n'));
        lines.remove_prefix(std::min(l.size() + 1, lines.size()));
        const size_t tab = l.find('\t', 2);
        if (l.starts_with("l\t") && n.news.size() < 12) n.news.emplace_back(l.substr(2, 200));
        else if (l.starts_with("n\t") && tab != l.npos && n.nodes.size() < 32) n.nodes.emplace_back(l.substr(2, tab - 2), l.substr(tab + 1));
    }
    std::lock_guard k(m_);
    from_ = from;
    if (n.nodes == live_.nodes && n.news == live_.news) return;
    n.count = live_.count + 1, n.still = live_.still, n.pixel = live_.pixel, n.heard = live_.heard, live_ = std::move(n);
}

void Picture::mark(std::string_view lines) {
    std::vector<std::pair<u64, Mark>> to;
    store_.read([&](const Graph& g) {
        while (!lines.empty()) {
            auto l = lines.substr(0, lines.find('\n'));
            lines.remove_prefix(std::min(l.size() + 1, lines.size()));
            std::vector<std::string_view> w;
            for (auto r = l;; r.remove_prefix(w.back().size() + 1)) if (w.push_back(r.substr(0, r.find('\t'))); w.back().size() == r.size()) break;
            unsigned bits = 0;
            if (w.size() < 3 || w.size() > 6 || std::from_chars(w[2].data(), w[2].data() + w[2].size(), bits).ptr != w[2].data() + w[2].size() || w[2].empty() || bits > 511) throw std::invalid_argument("that is no mark");
            w.resize(6);
            const u32 type = g.types.find(w[0]), row = type == kNone ? kNone : g.find(type, w[1]);
            if (row != kNone) to.emplace_back(g.id[row], Mark{u16(bits), {std::string(w[3].substr(0, 200)), std::string(w[4].substr(0, 200)), std::string(w[5].substr(0, 60))}});
        }
        return 0;
    });
    std::lock_guard k(m_);
    bool other = false;
    for (auto& [id, m] : to) if (Mark& is = marks_[id]; is != m) is = std::move(m), other = true;
    if (other) edit_++;
}

std::string Picture::wish() {
    std::lock_guard k(m_);
    heard_ = now();
    if (!live_.heard) live_.heard = true, live_.count++;
    return std::exchange(wish_, "");
}

// A line per change: "m ID X Y", "h ID" hidden, "d ID" deleted.
void Picture::load_edits() {
    for (size_t i = 0; i < std::size(kKept); i++) live_.*kKept[i].is = seen_[i] = kept(kKept[i]);
    std::ifstream f(file_ + ".edits");
    char what;
    u64 id;
    for (std::string l; std::getline(f, l);) {
        std::istringstream in(l);
        double x = 0, y = 0;
        if (!(in >> what >> std::hex >> id)) continue;
        if (what == 'h') edits_.hidden.insert(id);
        if (what == 'd') edits_.deleted.insert(id);
        if (what == 'm' && in >> x >> y && std::isfinite(x + y)) edits_.moved[id] = {x, y};
    }
}
std::string Picture::kept_file(const Kept& k) const { return (std::filesystem::absolute(file_).parent_path().parent_path() / k.file).string(); }
bool Picture::kept(const Kept& k) const { return access(kept_file(k).c_str(), F_OK) == 0; }
void Picture::save_edits() {
    if (edits_saved_) return;
    const std::string to = file_ + ".edits", tmp = to + ".tmp";
    std::ofstream f(tmp);
    f << std::setprecision(9);
    for (auto& [id, to] : edits_.moved) f << "m " << std::hex << id << " " << to.first << " " << to.second << "\n";
    for (u64 id : edits_.hidden) f << "h " << std::hex << id << "\n";
    for (u64 id : edits_.deleted) f << "d " << std::hex << id << "\n";
    f.close();
    if (f) edits_saved_ = std::rename(tmp.c_str(), to.c_str()) == 0; // else again with the next answer
    edits_saved_at_ = now();
}

// edit does what the user wants with the picked node. m_ is held.
void Picture::edit(const Ask& a) {
    for (size_t i = 0; i < std::size(kKept); i++) if (auto& k = kKept[i]; a.flags & k.what) {
        bool& is = live_.*k.is;
        is = !is, live_.count++;
        if (is) std::ofstream(kept_file(k)).flush(); // if it can't be written, it holds until the engine ends
        else std::remove(kept_file(k).c_str());
        seen_[i] = kept(k);
    }
    for (auto& j : kJobs) if (a.flags & j.what && live_.heard)
        store_.read([&](const Graph& g) { if (u32 r = g.find(a.picked); r != kNone) wish_ = std::string(j.name) + "\t" + g.types.names[g.type[r]] + "\t" + std::string(g.value(r)); return 0; });
    const u32 what = a.flags & (kMove | kHide | kDelete | kFocus | kShow | kUndo | kWork | kOnly);
    if (!what || !view_) return;
    if (what == kUndo) {
        if (undo_.empty()) return;
        edits_ = std::move(undo_.back()), undo_.pop_back();
    } else {
        if (what & (kMove | kHide | kDelete | kFocus) && !a.picked) return;
        Edits n = edits_;
        if (what == kMove) {
            if (!std::isfinite(a.px + a.py)) return;
            const u32 row = store_.read([&](const Graph& g) { return g.find(a.picked); });
            if (!view_->has(row)) return;
            const auto up = view_->above[view_->rank[row]];
            const double far = 8 * view_->room;
            n.moved[a.picked] = {std::clamp(a.px, -far, far) - up.first, std::clamp(a.py, -far, far) - up.second};
        }
        if (what == kHide) n.hidden.insert(a.picked);
        if (what == kDelete) n.deleted.insert(a.picked), n.hidden.erase(a.picked);
        if (what == kFocus) n.focus = a.picked;
        if (what == kShow) n.hidden.clear(), n.focus = 0, n.how &= kWork;
        if (what == kWork) n.how ^= kWork;
        if (what & kOnly) n.how = (n.how & kWork) | (n.how & what ? 0 : what);
        if ((what == kHide || what == kDelete) && n.focus == a.picked) n.focus = 0;
        if (what != kMove || a.flags & kFirst) { // a whole move is one step back
            undo_.push_back(edits_);
            if (undo_.size() > 50) undo_.erase(undo_.begin());
        }
        edits_ = std::move(n);
    }
    edit_++, edits_saved_ = false;
}

// alone gives the view of one node and what is around it. The first time there is none yet: the next build makes it. m_ is held.
std::shared_ptr<const View> Picture::alone(u64 id) {
    const double t = now();
    std::erase_if(alone_, [&](auto& a) { return t - a.asked > 10 && a.id != id; }); // its viewer is gone, or hidden
    auto a = std::find_if(alone_.begin(), alone_.end(), [&](auto& a) { return a.id == id; });
    if (a == alone_.end()) {
        if (alone_.size() == 16) return nullptr; // so many at a time
        alone_.push_back({id, t, nullptr}), edit_++;
        return nullptr;
    }
    a->asked = t;
    return a->view;
}

// shown takes in what build made. m_ is held.
void Picture::shown(std::shared_ptr<const View> v, const std::vector<Alone>& made) {
    view_ = std::move(v);
    for (auto& m : made) for (auto& a : alone_) if (a.id == m.id) a.view = m.view;
}

std::string Picture::answer(const Ask& a, std::string_view find) {
    std::shared_ptr<const View> v;
    std::shared_ptr<const Found> found;
    Live doing;
    {
        std::lock_guard l(m_);
        for (size_t i = 0; i < std::size(kKept); i++) // also changed in another graph
            if (const bool on = kept(kKept[i]); on != seen_[i]) seen_[i] = on, live_.count += live_.*kKept[i].is != on, live_.*kKept[i].is = on;
        edit(a);
        if (a.only) alone(a.only);
        if (!edits_saved_ && (!(a.flags & kMove) || now() - edits_saved_at_ > 1)) save_edits(); // the end of a move: with the next question
        const double idle = now() - ended_;
        const bool news = view_ && !busy_ && ((store_.log_size() != at_ && idle > std::max(.5, 5 * took_)) || (edit_ != edit_shown_ && (took_ < .01 || idle > took_)));
        if (!view_ || (news && took_ < .01)) { // a small graph: at once
            double t = now();
            auto one = alone_;
            auto all = build(at_, edits_, marks_, one);
            shown(std::move(all), one), edit_shown_ = edit_;
            ended_ = now(), took_ = ended_ - t;
        } else if (news) {
            if (t_.joinable()) t_.join();
            busy_ = true;
            t_ = std::thread([this, e = edits_, n = edit_, marks = marks_, one = alone_]() mutable {
                double t = now();
                u64 at = 0;
                std::shared_ptr<const View> v;
                try { v = build(at, e, marks, one); } catch (const std::exception&) {} // out of memory: the old picture stays
                std::lock_guard l(m_);
                if (v) shown(v, one), at_ = at, edit_shown_ = n;
                busy_ = false, ended_ = now(), took_ = ended_ - t;
            });
        }
        live_.heard &= now() - heard_ < 5;
        v = a.only ? alone(a.only) : nullptr;
        if (!v) v = view_;
        doing = live_, found = found_;
    }
    const auto had = found;
    std::string out = store_.read([&](const Graph& g) {
        if (find.empty()) return compose(g, *v, a, doing);
        if (found->text != find || found->version != v->version) {
            auto f = std::make_shared<Found>(Found{std::string(find), v->version, {}});
            std::string low = f->text;
            std::transform(low.begin(), low.end(), low.begin(), lower);
            g.search(low, [&](u32 r) { if (v->has(r)) f->at.push_back(v->rank[r]); return f->at.size() < 100000; });
            std::sort(f->at.begin(), f->at.end());
            found = f;
        }
        return compose(g, *v, a, doing, *found);
    });
    if (std::lock_guard l(m_); found != had) found_ = found; // not above: who holds m_ may wait for the store
    return out;
}
