#include "picture.hpp"

#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

Shown Edits::shown(const Graph& g, const Layout& l) const {
    Shown s;
    const u32 n = u32(l.at.size());
    for (auto& [id, to] : moved) // farther than a move can go (see edit): it was made in a layout that was far too wide
        if (u32 r = g.find(id); r < n && std::hypot(to.first, to.second) <= 23 * l.extent) s.moved.push_back({r, to});
    if (hidden.empty() && deleted.empty() && !focus) return s;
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
    s.hidden = u32(std::count_if(s.off.begin(), s.off.end(), [](u8 o) { return o == 1 || o == 2; }));
    return s;
}

static double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

std::string compose(const Graph& g, const View& v, const Ask& a, const Live& doing) {
    if (!std::isfinite(a.x + a.y + a.scale + a.pixels + a.px + a.py) || a.scale <= 0 || a.w < 1 || a.h < 1 || a.w > 16384 || a.h > 16384)
        throw std::invalid_argument("that is no view");
    SceneHead h{kSceneMagic};
    const u64 version = v.version + doing.count; // both only grow, so no two pictures share it
    h.version = version, h.nodes = u32(v.spot.size()), h.edges = g.edges();
    h.x = a.x, h.y = a.y, h.scale = a.scale, h.extent = v.extent, h.unit = v.unit() / v.k;
    h.hidden = v.hidden, h.focus = v.focus, h.cx = v.cx, h.cy = v.cy, h.still = doing.still;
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

    std::vector<Word> words;
    std::string text;
    auto word = [&](float x, float y, float r, std::string_view t, bool dim = false) { words.push_back({x, y, r, u32(t.size()) & 0x7fffffff, dim}), text += t; };
    std::vector<Line> links;
    u32 at = kNone;
    if (a.flags & kPick) at = v.pick(c, (a.px - a.x) * a.scale + a.w / 2., (a.py - a.y) * a.scale + a.h / 2.);
    else if (u32 row = a.picked ? g.find(a.picked) : kNone; row < v.rank.size()) at = v.rank[row];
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
    for (size_t i = 0; i < live.size(); i++) word(live[i].x, live[i].y, live[i].r, g.value(v.row[at_work[i]]).substr(0, 64)); // always named
    std::erase_if(s.labels, [&](auto& q) { return std::find(at_work.begin(), at_work.end(), q.rank) != at_work.end(); });
    for (auto& q : s.labels) word(px(q.x, c.x), px(q.y, c.y), float(q.r * c.scale), g.value(v.row[q.rank]).substr(0, 32), v.spot[q.rank].color == View::kGone);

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
std::shared_ptr<const View> Picture::build(u64& at, const Edits& e) {
    Shown s = store_.read([&](const Graph& g) {
        at = store_.log_size();
        if (layout_.at.empty()) layout_.load(file_, g);
        saved_ &= layout_.at.size() == g.nodes();
        layout_.update(g);
        return e.shown(g, layout_);
    });
    auto v = std::make_shared<View>();
    v->build(layout_, s);
    static std::atomic<u64> made = u64(std::chrono::system_clock::now().time_since_epoch() / std::chrono::microseconds(1)); // a viewer may have seen an earlier engine
    v->version = ++made;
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
    n.count = live_.count + 1, n.still = live_.still, live_ = std::move(n);
}

// A line per change: "m ID X Y", "h ID" hidden, "d ID" deleted.
void Picture::load_edits() {
    live_.still = still_seen_ = access(still_file().c_str(), F_OK) == 0;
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
std::string Picture::still_file() const { return (std::filesystem::absolute(file_).parent_path().parent_path() / "graph-still").string(); }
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
    if (a.flags & kStill) {
        live_.still = !live_.still, live_.count++;
        if (live_.still) std::ofstream(still_file()).flush(); // if it can't be written, it holds until the engine ends
        else std::remove(still_file().c_str());
        still_seen_ = access(still_file().c_str(), F_OK) == 0;
    }
    const u32 what = a.flags & (kMove | kHide | kDelete | kFocus | kShow | kUndo);
    if (!what || !view_) return;
    if (what == kUndo) {
        if (undo_.empty()) return;
        edits_ = std::move(undo_.back()), undo_.pop_back();
    } else {
        if (what != kShow && !a.picked) return;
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
        if (what == kShow) n.hidden.clear(), n.focus = 0;
        if ((what == kHide || what == kDelete) && n.focus == a.picked) n.focus = 0;
        if (what != kMove || a.flags & kFirst) { // a whole move is one step back
            undo_.push_back(edits_);
            if (undo_.size() > 50) undo_.erase(undo_.begin());
        }
        edits_ = std::move(n);
    }
    edit_++, edits_saved_ = false;
}

std::string Picture::answer(const Ask& a) {
    std::shared_ptr<const View> v;
    Live doing;
    {
        std::lock_guard l(m_);
        if (const bool off = access(still_file().c_str(), F_OK) == 0; off != still_seen_) still_seen_ = off, live_.count += live_.still != off, live_.still = off; // also in another graph
        edit(a);
        if (!edits_saved_ && (!(a.flags & kMove) || now() - edits_saved_at_ > 1)) save_edits(); // the end of a move: with the next question
        const double idle = now() - ended_;
        const bool news = view_ && !busy_ && ((store_.log_size() != at_ && idle > std::max(.5, 5 * took_)) || (edit_ != edit_shown_ && (took_ < .01 || idle > took_)));
        if (!view_ || (news && took_ < .01)) { // a small graph: at once
            double t = now();
            view_ = build(at_, edits_), edit_shown_ = edit_;
            ended_ = now(), took_ = ended_ - t;
        } else if (news) {
            if (t_.joinable()) t_.join();
            busy_ = true;
            t_ = std::thread([this, e = edits_, n = edit_] {
                double t = now();
                u64 at = 0;
                std::shared_ptr<const View> v;
                try { v = build(at, e); } catch (const std::exception&) {} // out of memory: the old picture stays
                std::lock_guard l(m_);
                if (v) view_ = v, at_ = at, edit_shown_ = n;
                busy_ = false, ended_ = now(), took_ = ended_ - t;
            });
        }
        v = view_, doing = live_;
    }
    return store_.read([&](const Graph& g) { return compose(g, *v, a, doing); });
}
