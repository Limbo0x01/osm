// View is a layout as a picture: what to draw for a part of it at a zoom. No graphics API here.
//
// The rule that keeps weak computers fast: what is drawn depends on the screen, never on the size of the graph.
//   nodes  are sorted along a Z-order curve, so any square of the plane is one run of the array. Coarser levels, in the
//          same order, merge the nodes of a cell of about two pixels into one spot
//   edges  are picked for the view on another thread, until they would fill a given number of pixels
#pragma once
#include <algorithm>
#include <cmath>
#include <numeric>
#include <string>
#include <unordered_map>

#include "layout.hpp"
#include "scene.hpp"

struct Label { float x, y, r; u32 rank; };
struct Camera {
    double x = .5, y = .5, scale = 1000; // the middle, and pixels per unit. The picture is the unit square
    int w = 1, h = 1;
    float ui = 1; // how much larger than usual text is, in pixels
};
struct Run { u32 from, to; };
struct Runs { std::string guard, tech, os; bool operator==(const Runs&) const = default; }; // the firewall or CDN before a node, its software, its operating system
// What the user has changed about the picture, on top of the layout, which never learns of it.
struct Shown {
    std::vector<u8> off;                      // by row, not 0: isn't shown. Empty: all is
    std::vector<std::pair<u32, std::pair<double, double>>> moved; // row, its place from its parent
    std::vector<u16> mark;                    // by row, or empty: what osm says about it
    std::unordered_map<u32, Runs> runs;       // by row
    u32 hidden = 0, focus = 0, how = 0;       // as in SceneHead
};
struct Scene { // picked for a camera; good for views near it
    Camera cam;
    std::vector<Line> lines;
    std::vector<Label> labels;
    double pixels = 0, ms = 0;
};

class View {
public:
    static constexpr int kLevels = 14, kFirst = 5;
    static constexpr u32 kGone = 0x9656473f; // dark gray, in the scene's order of bytes
    static constexpr u32 kNoAnswer = 0xff39302b; // darker, and not see-through; a light ring lies around it
    static constexpr double kGrow = .25; // how much more than the screen a scene covers, on each side
    // By rank, the place on the curve.
    std::vector<Spot> spot;
    std::vector<u32> key, row, parent; // parent: a rank, kNone for a root
    std::vector<float> cluster;        // radius of a node with all that hangs on it
    std::vector<u32> rank;             // by row, kNone if it isn't shown
    std::vector<std::pair<float, float>> above; // by rank: where its parent lies, in the layout's units, shown or not
    std::vector<u8> faint;             // of the edge to the parent: a thousand edges in one place must not make a white blot
    struct Level { std::vector<Spot> spot; std::vector<u32> key; };
    Level level[kLevels];
    std::vector<u32> by_length, by_cluster, sample; // ranks, longest edge to the parent first; ranks, largest first; edges, shuffled

    static constexpr u32 rgb(u32 hex, u32 a = 255) { return (hex >> 16 & 255) | (hex & 0xff00) | (hex & 255) << 16 | a << 24; }
    static u32 color_of(std::string_view type, std::string_view cat) {
        if (type == "domain" || type == "organization") return rgb(0x22d3ee);
        if (type == "subdomain") return rgb(0x2dd4bf);
        if (type == "vulnerability") return rgb(0xfb923c);
        if (cat == "security") return rgb(0xff3b5c);
        if (cat == "infrastructure") return rgb(0x3b82f6);
        if (cat == "network") return rgb(0xa855f7);
        if (cat == "web") return rgb(0x6d83b8);
        if (cat == "technology") return rgb(0x94a3b8);
        return rgb(0x64748b);
    }

    static bool is_host(std::string_view type) { return type == "domain" || type == "subdomain" || type == "ip"; }
    static u32 work_color(u16 mark) {
        return rgb(mark & kFinding ? 0xff3b5c : mark & kTested ? 0x22c55e : mark & kLooked ? 0xfacc15 : 0x60a5fa);
    }

    std::vector<u16> mark;  // by row, or empty
    std::unordered_map<u32, Runs> software; // by row
    std::vector<u32> dead;  // ranks of what answers nothing
    std::vector<u32> fresh; // ranks of what is new, or missing, since the last visit
    u32 how = 0;
    u16 mark_of(u32 r) const { return r < mark.size() ? mark[r] : 0; }

    double cx = 0, cy = 0, room = 1; // the middle of what is shown; the layout's own extent
    u32 hidden = 0, focus = 0;
    double k = 1; // the unit square per unit of the layout, and its middle is the layout's 0,0
    double extent = 1;
    u64 version = 0;

    void build(const Layout& a, const Shown& s = {}) {
        const u32 all = u32(a.at.size());
        std::vector<u32> color(a.types.size()), kin(all);
        std::vector<float> size(color.size());
        for (u32 t = 0; t < color.size(); t++) color[t] = color_of(a.types[t], a.cats[t]), size[t] = Layout::size(a.types[t], a.cats[t]);
        std::vector<double> x(all), y(all);
        for (u32 i = 0; i < all; i++) x[i] = a.at[i].x, y[i] = a.at[i].y;
        for (auto& [i, to] : s.moved) x[i] = to.first, y[i] = to.second;
        for (u32 i : a.order) {
            if (u32 p = a.up[i]; p != kNone) x[i] += x[p], y[i] += y[p], kin[p]++;
        }
        auto shown = [&](u32 i) { return s.off.empty() || !s.off[i]; };
        double reach = room = extent = a.extent;
        cx = cy = 0, hidden = s.hidden, focus = s.focus, how = s.how, mark = s.mark, software = s.runs, fresh.clear(), dead.clear();
        std::vector<char> host(color.size());
        if (how & kWork) for (u32 t = 0; t < color.size(); t++) host[t] = is_host(a.types[t]), color[t] = rgb(a.cats[t] == "security" ? 0xff3b5c : 0x3b4a63);
        if (!s.off.empty() || !s.moved.empty()) {
            double x0 = 1e300, x1 = -1e300, y0 = 1e300, y1 = -1e300;
            for (u32 i = 0; i < all; i++) if (shown(i)) x0 = std::min(x0, x[i]), x1 = std::max(x1, x[i]), y0 = std::min(y0, y[i]), y1 = std::max(y1, y[i]);
            if (x0 <= x1) cx = (x0 + x1) / 2, cy = (y0 + y1) / 2;
            extent = 12; // a few nodes needn't fill the screen
            for (u32 i = 0; i < all; i++) if (shown(i)) extent = std::max(extent, std::hypot(x[i] - cx, y[i] - cy) + 4), reach = std::max(reach, std::hypot(x[i], y[i]) + 4);
        }
        k = 1 / std::exp2(std::ceil(std::log2(reach * 2.04)));
        std::vector<u64> z;
        z.reserve(all);
        for (u32 i = 0; i < all; i++) if (shown(i)) z.push_back(u64(morton(cell(x[i] * k + .5), cell(y[i] * k + .5))) << 32 | i);
        const u32 n = u32(z.size());
        std::sort(z.begin(), z.end());
        spot.resize(n), key.resize(n), row.resize(n), parent.resize(n), cluster.resize(n), rank.assign(all, kNone), above.assign(n, {0, 0}), faint.resize(n);
        for (u32 i = 0; i < n; i++) row[i] = u32(z[i]), key[i] = u32(z[i] >> 32), rank[row[i]] = i;
        for (u32 i = 0; i < n; i++) {
            u32 o = row[i], t = a.type[o], p = a.up[o];
            // What nobody has proven is see-through, and what is gone is gray.
            const u32 own = host[t] ? work_color(mark_of(o)) : color[t];
            u32 c = a.look[o] == 2 ? kGone : mark_of(o) & kDead ? kNoAnswer : a.look[o] ? (own & 0xffffff) | 110u << 24 : own;
            if (mark_of(o) & kNew) fresh.push_back(i);
            if (mark_of(o) & kDead && a.look[o] != 2) dead.push_back(i);
            spot[i] = {float(x[o] * k + .5), float(y[o] * k + .5), float(size[t] * k), c};
            if (p != kNone) above[i] = {float(x[p]), float(y[p])};
            cluster[i] = float(a.at[o].r * k);
            faint[i] = u8(255 * std::min(1.f, 6 / std::sqrt(float(p == kNone ? 0 : kin[p]) + 1)));
            parent[i] = p == kNone ? kNone : rank[p]; // kNone also if that one isn't shown
        }
        unit_ = n ? std::min_element(spot.begin(), spot.end(), [](auto& p, auto& q) { return p.r < q.r; })->r : 1;
        for (int l = kFirst; l < kLevels; l++) merge(l);

        std::vector<float> len(n);
        for (u32 i = 0; i < n; i++) if (parent[i] != kNone) len[i] = std::hypot(spot[i].x - spot[parent[i]].x, spot[i].y - spot[parent[i]].y);
        by_length.resize(n), by_cluster.resize(n);
        std::iota(by_length.begin(), by_length.end(), 0), std::iota(by_cluster.begin(), by_cluster.end(), 0);
        std::sort(by_length.begin(), by_length.end(), [&](u32 a, u32 b) { return len[a] > len[b]; });
        std::sort(by_cluster.begin(), by_cluster.end(), [&](u32 a, u32 b) { return cluster[a] > cluster[b]; });
        // From afar, a sample stands for all links between clusters.
        sample.clear();
        for (u32 i = 0, m = std::min(a.edges, 200000u); i < m; i++) sample.push_back(u32((u64(i) * 2654435761u + 12345) % a.edges));
    }

    // level_for says which level has cells of about two pixels; kLevels = the nodes themselves.
    int level_for(double scale) const {
        int l = std::max(kFirst, int(std::ceil(std::log2(scale / 2.2))));
        return l >= kLevels || level[l].spot.size() * 10 > spot.size() * 8 ? kLevels : l;
    }
    const std::vector<Spot>& spots(int l) const { return l == kLevels ? spot : level[l].spot; }

    // runs gives the parts of a level inside a rectangle, and a little more.
    std::vector<Run> runs(int l, double x0, double y0, double x1, double y1) const {
        auto& keys = l == kLevels ? key : level[l].key;
        int fine = l == kLevels ? 16 : l, c = std::clamp(int(std::log2(6 / std::max({x1 - x0, y1 - y0, 1e-9}))), 0, fine);
        auto at = [&](double v) { return u32(std::clamp(v, 0., 1.) * double(1u << c) * .999999); };
        std::vector<u32> cells;
        if (x1 > 0 && y1 > 0 && x0 < 1 && y0 < 1)
            for (u32 y = at(y0); y <= at(y1); y++) for (u32 x = at(x0); x <= at(x1); x++) cells.push_back(morton(x, y));
        std::sort(cells.begin(), cells.end());
        std::vector<Run> out;
        int up = 2 * (fine - c);
        for (u32 z : cells) {
            u32 a = u32(std::lower_bound(keys.begin(), keys.end(), u64(z) << up) - keys.begin());
            u32 b = u32(std::lower_bound(keys.begin() + a, keys.end(), u64(z + 1ull) << up) - keys.begin());
            if (a == b) continue;
            if (!out.empty() && out.back().to == a) out.back().to = b;
            else out.push_back({a, b});
        }
        return out;
    }
    std::vector<Run> runs(int l, const Camera& c, double grow = 0) const {
        double hw = c.w / c.scale * (.5 + grow), hh = c.h / c.scale * (.5 + grow);
        return runs(l, c.x - hw, c.y - hh, c.x + hw, c.y + hh);
    }

    u32 pick(const Camera& c, double px, double py) const { // the node under a pixel
        double x = c.x + (px - c.w / 2.) / c.scale, y = c.y + (py - c.h / 2.) / c.scale, near = 5 / c.scale, best = 1e9;
        double reach = std::max(near, 3.4 * double(unit()));
        u32 hit = kNone;
        for (auto r : runs(kLevels, x - reach, y - reach, x + reach, y + reach))
            for (u32 i = r.from; i < r.to; i++) {
                double d = std::hypot(spot[i].x - x, spot[i].y - y) - std::min(double(spot[i].r), 30 * c.ui / c.scale) /* none is drawn larger */;
                if (d < near && d < best) best = d, hit = i;
            }
        return hit;
    }
    float unit() const { return unit_; }

    bool has(u32 r) const { return r < rank.size() && rank[r] != kNone; } // is the node of this row shown?

    // compose picks edges and labels for a view and half a screen around it. pixels: how many the edges may touch.
    // g may have grown since build.
    Scene compose(const Graph& g, const Camera& c, double pixels) const {
        Scene s{c, {}, {}, 0, 0};
        const double x0 = c.x - c.w / c.scale * (.5 + kGrow), x1 = 2 * c.x - x0, y0 = c.y - c.h / c.scale * (.5 + kGrow), y1 = 2 * c.y - y0;
        const float sc = float(c.scale), diag = float(std::hypot(c.w, c.h));
        auto inside = [&](const Spot& p) { return p.x > x0 && p.x < x1 && p.y > y0 && p.y < y1; };
        auto vis = runs(kLevels, c, kGrow);
        u64 seen = 0;
        for (auto r : vis) seen += r.to - r.from;
        auto line = [&](const Spot& a, const Spot& b, float alpha) {
            float len = std::hypot(a.x - b.x, a.y - b.y) * sc;
            if (len < 2) return;
            alpha *= std::min(1.f, (len - 2) / 8);
            auto fade = [&](u32 k) { return (k & 0xffffff) | u32(alpha * float(k >> 24)) << 24; };
            s.lines.push_back({a.x, a.y, b.x, b.y, fade(a.color), fade(b.color)});
            s.pixels += (std::min(len, diag) + 2) * 3;
        };
        auto twig = [&](u32 i) { // in the child's color, or a cluster would be all one color
            Spot p = spot[parent[i]];
            if (faint[i] < 128) p.color = spot[i].color;
            line(spot[i], p, .6f * float(faint[i]) / 255);
        };
        // The tree: from the list of long edges, or from the nodes in view, whichever is shorter.
        size_t longs = size_t(std::partition_point(by_length.begin(), by_length.end(), [&](u32 i) {
            u32 p = parent[i];
            return p != kNone && std::hypot(spot[i].x - spot[p].x, spot[i].y - spot[p].y) * sc >= 2; }) - by_length.begin());
        const double tree = pixels * .75;
        const size_t most = 120000;
        std::vector<u32> twigs;
        double sum = 0;
        auto may = [&](u32 i) {
            if (parent[i] == kNone) return;
            const Spot &a = spot[i], &b = spot[parent[i]];
            float len = std::hypot(a.x - b.x, a.y - b.y) * sc;
            if (len >= 2 && (inside(a) || inside(b))) twigs.push_back(i), sum += (std::min(len, diag) + 2) * 3;
        };
        if (longs < seen) for (size_t i = 0; i < longs; i++) may(by_length[i]);
        else for (auto r : vis) for (u32 i = r.from; i < r.to; i++) may(i);
        // Too many: leave some out everywhere, always the same ones, instead of all in one place.
        u32 keep = u32(std::min({1., tree / (sum + 1), double(most) / double(twigs.size() + 1)}) * 4294967295.);
        for (u32 i : twigs) if (i * 2654435761u <= keep && s.pixels < tree) twig(i);
        // Links across the tree: a sample from afar, all of them from near.
        auto cross = [&](u32 e) {
            if (!has(g.src[e]) || !has(g.dst[e])) return;
            u32 a = rank[g.src[e]], b = rank[g.dst[e]];
            if (parent[a] == b || parent[b] == a || g.eprov[e].status() != Status::Active) return;
            float len = std::hypot(spot[a].x - spot[b].x, spot[a].y - spot[b].y) * sc;
            float al = std::clamp(70.f / (len + 60), .03f, .3f) * (seen * 3 > spot.size() ? .6f : 1);
            line(spot[a], spot[b], g.eprov[e].state() == State::Observed ? al : al * .6f);
        };
        double deg = 2. * g.edges() / std::max(1u, g.nodes()), part = std::min(1., 60000 / (double(seen) * deg + 1));
        if (seen * 3 > spot.size()) {
            for (u32 e : sample) {
                if (s.pixels > pixels || s.lines.size() > 2 * most) break;
                if (has(g.src[e]) && has(g.dst[e]) && (inside(spot[rank[g.src[e]]]) || inside(spot[rank[g.dst[e]]]))) cross(e);
            }
        } else {
            u32 cut = u32(part * 4294967295.);
            for (auto r : vis)
                for (u32 i = r.from; i < r.to && s.pixels < pixels; i++) {
                    if (i * 2654435761u > cut) continue; // the same nodes each time, so nothing flickers
                    int left = 64; // of a hub
                    for (bool in : {false, true}) g.each_edge(row[i], in, [&](u32 e, u32) { cross(e); return --left > 0 && s.pixels < pixels; });
                }
        }
        labels(s, vis, seen, inside);
        return s;
    }

private:
    float unit_ = 0;

    static u32 cell(double v) { return u32(std::clamp(v, 0., .9999999) * 65536); }
    static u32 spread(u32 v) {
        v = (v | v << 8) & 0x00ff00ff; v = (v | v << 4) & 0x0f0f0f0f; v = (v | v << 2) & 0x33333333;
        return (v | v << 1) & 0x55555555;
    }
    static u32 morton(u32 x, u32 y) { return spread(x) | spread(y) << 1; }

    void merge(int l) {
        Level& v = level[l];
        const int down = 32 - 2 * l;
        const float size = 1.f / float(1u << l);
        for (u32 i = 0; i < spot.size();) {
            u32 z = key[i] >> down;
            double x = 0, y = 0, sum = 0, area = 0, c[3] = {};
            for (; i < spot.size() && key[i] >> down == z; i++) {
                const Spot& s = spot[i];
                double w = double(s.r) * s.r * (s.color >> 24) / 255;
                area += w;
                if ((s.color & 0xffffff) == (rgb(0xff3b5c) & 0xffffff)) w *= 12; // a finding must show from afar
                x += s.x * w, y += s.y * w, sum += w;
                for (int k = 0; k < 3; k++) c[k] += (s.color >> 8 * k & 255) * w;
            }
            u32 col = 0;
            for (int k = 0; k < 3; k++) col |= u32(c[k] / sum) << 8 * k;
            // As much light as the nodes had: a full cell is opaque, a nearly empty one faint.
            double full = std::min(1., area * 3.14 / (double(size) * size));
            v.key.push_back(z);
            v.spot.push_back({float(x / sum), float(y / sum), size * .62f, col | u32(255 * std::max(.12, std::pow(full, .7))) << 24});
        }
    }

    template <class In>
    void labels(Scene& s, const std::vector<Run>& vis, u64 seen, In&& inside) const {
        const float sc = float(s.cam.scale) / s.cam.ui, least = 30;
        std::vector<u32> some;
        const std::vector<u32>* from = &by_cluster;
        if (seen < 20000) { // near: only what is in view
            for (auto r : vis) for (u32 i = r.from; i < r.to; i++) if (cluster[i] * sc >= least || spot[i].r * sc > 9) some.push_back(i);
            std::sort(some.begin(), some.end(), [&](u32 a, u32 b) { return cluster[a] != cluster[b] ? cluster[a] > cluster[b] : a < b; });
            from = &some;
        }
        std::vector<char> taken(64 * 128);
        size_t looked = 0;
        for (u32 i : *from) {
            if ((from == &by_cluster && cluster[i] * sc < least) || s.labels.size() >= 90 || ++looked > 30000) break;
            if (!inside(spot[i])) continue;
            // One label per box of the screen, about as large as the text.
            int bx = int((spot[i].x - s.cam.x) * sc / 150 + 32), by = int((spot[i].y - s.cam.y) * sc / 26 + 64);
            if (bx < 1 || bx > 62 || by < 0 || by > 127 || taken[size_t(by * 64 + bx)] || taken[size_t(by * 64 + bx - 1)] || taken[size_t(by * 64 + bx + 1)]) continue;
            taken[size_t(by * 64 + bx)] = 1;
            s.labels.push_back({spot[i].x, spot[i].y, spot[i].r, i});
        }
    }
};
