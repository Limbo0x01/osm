// Layout says where each node lies, and keeps it there. A node hangs on the one that reached it first; its children lie
// in rings around it. Each cluster has some room to grow. A new node takes free room and moves nobody. A cluster that
// outgrows its room moves alone, to a place with more; at the top the smaller neighbors make way for it.
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdio>

#include "graph.hpp"

class Layout {
public:
    struct Place { float x, y, r, in, wide, turn; }; // from the parent; the room; the open ring: inner radius, width, angle used
    std::vector<Place> at;   // by row
    std::vector<u32> up;     // the parent, kNone for a root
    std::vector<u32> order;  // parents before children
    std::vector<u8> type, look; // as of the last update. look: 0 fine, 1 unproven, 2 gone
    std::vector<std::string> types, cats;
    u32 edges = 0;
    double extent = 1;

    static bool root(std::string_view t) { return t == "domain" || t == "organization"; }
    static float size(std::string_view t, std::string_view cat) {
        return root(t) ? 3.4f : t == "subdomain" ? 1.7f : cat == "security" ? 1.6f : t == "ip" ? 1.3f : 1.f;
    }

    // update takes in what is new in g. Its work grows with that, apart from a copy of the types.
    void update(const Graph& g) {
        const u32 old = u32(at.size()), n = g.nodes();
        types = g.types.names, cats = g.type_cat, edges = g.edges();
        type.resize(n), look.resize(n);
        for (u32 i = 0; i < n; i++) type[i] = g.type[i], look[i] = g.nprov[i].status() != Status::Active ? 2 : g.nprov[i].state() != State::Observed;
        if (n == old) return;
        at.resize(n), up.resize(n, kNone);

        // From the domains and from what is already there, breadth first.
        std::vector<char> met(n - old);
        size_t walked = old;
        auto add = [&](u32 i, u32 p) { met[i - old] = 1, up[i] = p, order.push_back(i); };
        const u32 holds = g.rels.find("CONTAINS");
        auto walk = [&](bool all) {
            for (; walked < order.size(); walked++)
                for (bool in : {false, true})
                    g.each_edge(order[walked], in, [&](u32 e, u32 o) { if ((all || (!in && g.rel[e] == holds)) && o >= old && o < n && !met[o - old]) add(o, order[walked]); return true; });
        };
        for (u32 i = old; i < n; i++) if (root(types[type[i]])) add(i, kNone);
        // What contains a node is its parent, whatever else leads there.
        for (u32 i = old; old && i < n; i++) {
            u32 left = 256;
            if (!met[i - old]) g.each_edge(i, true, [&](u32 e, u32 o) { if (o < old && g.rel[e] == holds) { add(i, o); return false; } return --left > 0; });
        }
        walk(false), walked = old;
        // First what an edge leads to (a host's address hangs on the host, not on its network), then what only leads elsewhere.
        for (bool in : {true, false}) {
            for (u32 i = old; old && i < n; i++) {
                if (met[i - old]) continue;
                u32 p = kNone, left = 256;
                g.each_edge(i, in, [&](u32, u32 o) { if (o < old) p = std::min(p, o); return --left > 0; });
                if (p != kNone) add(i, p);
            }
            walk(true);
        }
        for (u32 i = old; i < n; i++) if (!met[i - old]) add(i, kNone), walk(true);

        // The new clusters from the leaves up, each as a whole; then put them where they belong.
        std::vector<u32> first(size_t(n - old) + 2), kids(n - old), tops, fresh;
        for (size_t i = old; i < n; i++) if (u32 p = up[order[i]]; p != kNone && p >= old) first[p - old + 2]++;
        for (size_t i = 2; i < first.size(); i++) first[i] += first[i - 1];
        for (size_t i = old; i < n; i++) {
            u32 c = order[i], p = up[c];
            if (p == kNone) fresh.push_back(c); else if (p < old) tops.push_back(c); else kids[first[p - old + 1]++] = c;
        }
        auto by_room = [&](u32 a, u32 c) { return at[a].r != at[c].r ? at[a].r < at[c].r : a < c; };
        for (size_t i = n; i-- > old;) {
            u32 p = order[i];
            u32 *b = kids.data() + first[p - old], *e = kids.data() + first[p - old + 1];
            std::sort(b, e, by_room);
            auto& t = types[type[p]];
            float in = size(t, cats[type[p]]) * 1.5f, used = rings(b, u32(e - b), in, p);
            at[p] = {0, 0, b != e ? used * 1.15f : root(t) || t == "subdomain" || t == "ip" ? in * 1.8f : in, used, 0, 0};
        }
        for (u32 c : tops) put(up[c], c);
        std::sort(fresh.begin(), fresh.end(), [&](u32 a, u32 c) { return by_room(c, a); });
        if (roots_.empty() && fresh.size() < 100000) pack(fresh), roots_ = fresh, measure();
        else for (u32 c : fresh) roots_.push_back(c), settle(c);
        measure();
    }

    void save(const std::string& path, u64 last_id) const {
        const u64 n = at.size(), head[4] = {kMagic, n, last_id, 0};
        std::string tmp = path + ".tmp";
        std::FILE* f = std::fopen(tmp.c_str(), "wb");
        if (!f) return;
        bool ok = std::fwrite(head, sizeof head, 1, f) == 1 && std::fwrite(at.data(), sizeof(Place), n, f) == n && std::fwrite(up.data(), 4, n, f) == n &&
                  std::fwrite(order.data(), 4, n, f) == n;
        if (std::fclose(f) || !ok || std::rename(tmp.c_str(), path.c_str())) std::remove(tmp.c_str());
    }
    // load returns false, and leaves the layout empty, if the file isn't about this graph or is damaged.
    bool load(const std::string& path, const Graph& g) {
        std::FILE* f = std::fopen(path.c_str(), "rb");
        if (!f) return false;
        u64 head[4] = {};
        bool ok = std::fread(head, sizeof head, 1, f) == 1 && head[0] == kMagic && head[1] && head[1] <= g.nodes() && head[2] == g.id[head[1] - 1];
        if (ok) {
            const u64 n = head[1];
            at.resize(n), up.resize(n), order.resize(n);
            ok = std::fread(at.data(), sizeof(Place), n, f) == n && std::fread(up.data(), 4, n, f) == n && std::fread(order.data(), 4, n, f) == n && std::fgetc(f) == EOF;
            std::vector<char> met(n);
            for (u64 i = 0; ok && i < n; i++) {
                u32 c = order[i];
                ok = c < n && !met[c] && (up[c] == kNone || (up[c] < n && met[up[c]]));
                if (!ok) break;
                met[c] = 1;
                const Place& p = at[c];
                ok = std::isfinite(p.x + p.y + p.r + p.in + p.wide + p.turn) && p.r > 0;
                if (up[c] == kNone) roots_.push_back(c);
            }
        }
        std::fclose(f);
        if (!ok) at.clear(), up.clear(), order.clear(), roots_.clear();
        measure();
        return ok;
    }

private:
    static constexpr float kTurn = 6.2831853f;
    static constexpr u64 kMagic = 0x3159414c474f; // "OGLAY1"
    std::vector<u32> roots_;
    Place sky_{};

    // slot takes a piece of the open ring for a circle, or opens the next ring. No two circles of a ring overlap: each has
    // the wedge that it touches.
    static void slot(Place& ring, Place& c, u32 seed) {
        auto wedge = [&] { return 2 * std::asin(std::min(1.f, c.r / (ring.in + ring.wide / 2 + 1e-6f))) * 1.01f; };
        ring.wide = std::max(ring.wide, 2 * c.r); // nothing lies outside of it, so it can get wider
        if (ring.turn + wedge() > kTurn) ring.in += ring.wide * 1.03f, ring.wide = 2 * c.r, ring.turn = 0;
        float a = wedge(), d = ring.in + ring.wide / 2, w = float(seed * 2654435761u >> 16) / 65536 * kTurn + ring.in + ring.turn + a / 2;
        c.x = std::cos(w) * d, c.y = std::sin(w) * d;
        ring.turn += a;
    }
    void put(u32 p, u32 c) {
        for (float spare = 1.5f;; spare = 1.15f) { // little for those above, or it would add up
            Place& q = at[p];
            slot(q, at[c], p);
            float used = q.in + q.wide;
            if (used <= q.r) return;
            q.r = used * spare; // so that it happens rarely
            if (up[p] == kNone) return widen(p);
            c = p, p = up[p];
        }
    }
    bool apart(u32 a, u32 b) const { return std::hypot(at[a].x - at[b].x, at[a].y - at[b].y) >= (at[a].r + at[b].r) * .9999f; }
    void widen(u32 p) { // a root needs more room
        sky_.turn = kTurn; // it may reach into the open ring
        std::vector<u32> in_the_way;
        for (u32 q : roots_) if (q != p && !apart(p, q)) in_the_way.push_back(q);
        extent = std::max(extent, reach(p));
        for (u32 q : in_the_way) if (at[q].r > at[p].r) return settle(p);
        for (u32 q : in_the_way) settle(q);
    }
    double reach(u32 p) const { return std::hypot(at[p].x, at[p].y) + at[p].r; }
    void measure() {
        extent = 1;
        for (u32 p : roots_) extent = std::max(extent, reach(p));
    }
    void settle(u32 c) { // the free place nearest to the middle
        Place& p = at[c];
        if (roots_.size() > 300) { // shortcut: with many roots just outside of them all, a grid of free places when that looks bad
            if (sky_.turn >= kTurn || sky_.in + sky_.wide < extent * .9999) sky_ = {0, 0, 0, float(extent) * 1.01f, 0, 0};
            slot(sky_, p, 1);
        } else if (roots_.size() == 1) {
            p.x = p.y = 0;
        } else {
            struct Try { float d, x, y; };
            std::vector<Try> all;
            for (u32 q : roots_)
                for (int k = 0; q != c && k < 24; k++) {
                    float w = float(k) * kTurn / 24, d = (at[q].r + p.r) * 1.02f, x = at[q].x + std::cos(w) * d, y = at[q].y + std::sin(w) * d;
                    all.push_back({std::hypot(x, y) + p.r, x, y});
                }
            std::sort(all.begin(), all.end(), [](const Try& a, const Try& b) { return a.d < b.d; });
            for (auto& t : all) { // the farthest one is always free
                p.x = t.x, p.y = t.y;
                if (std::all_of(roots_.begin(), roots_.end(), [&](u32 q) { return q == c || apart(c, q); })) break;
            }
        }
        extent = std::max(extent, reach(c));
    }

    // rings puts circles around a middle of radius inner and returns the radius of the whole. No two overlap.
    float rings(const u32* kid, u32 n, float inner, u32 seed) {
        auto angle = [&](u32 i) { return 2 * std::asin(at[kid[i]].r / (inner + at[kid[i]].r + 1e-6f)); };
        for (u32 i = 0; i < n;) {
            float sum = 0, big = 0;
            u32 e = i;
            for (; e < n; e++) {
                float a = angle(e);
                if (e > i && sum + a > kTurn) break;
                sum += a, big = std::max(big, at[kid[e]].r);
            }
            float gap = (kTurn - sum) / float(e - i), w = float(seed * 2654435761u >> 16) / 65536 * kTurn + inner, d = inner + big;
            for (; i < e; i++) {
                float a = angle(i);
                w += a / 2;
                at[kid[i]].x = std::cos(w) * d, at[kid[i]].y = std::sin(w) * d;
                w += a / 2 + gap;
            }
            inner += 2 * big * 1.03f;
        }
        return inner * (n ? 1.03f : 1);
    }

    // pack lays circles close together, each new one where it is nearest to the middle (Wang et al. 2006, as in d3's
    // packSiblings).
    void pack(const std::vector<u32>& c) {
        const size_t n = c.size();
        auto R = [&](u32 i) { return double(at[c[i]].r) * 1.04; };
        std::vector<double> X(n), Y(n);
        std::vector<u32> next(n), prev(n);
        auto place = [&](u32 b, u32 a, u32 q) { // q touches a and b
            double dx = X[b] - X[a], dy = Y[b] - Y[a], d2 = dx * dx + dy * dy, a2 = (R(a) + R(q)) * (R(a) + R(q)), b2 = (R(b) + R(q)) * (R(b) + R(q));
            if (a2 > b2) {
                double u = (d2 + b2 - a2) / (2 * d2), v = std::sqrt(std::max(0., b2 / d2 - u * u));
                X[q] = X[b] - u * dx - v * dy, Y[q] = Y[b] - u * dy + v * dx;
            } else {
                double u = (d2 + a2 - b2) / (2 * d2), v = std::sqrt(std::max(0., a2 / d2 - u * u));
                X[q] = X[a] + u * dx - v * dy, Y[q] = Y[a] + u * dy + v * dx;
            }
        };
        auto hits = [&](u32 a, u32 b) { double d = R(a) + R(b) - 1e-6, dx = X[a] - X[b], dy = Y[a] - Y[b]; return d > 0 && d * d > dx * dx + dy * dy; };
        auto score = [&](u32 a) {
            u32 b = next[a];
            double s = R(a) + R(b), dx = (X[a] * R(b) + X[b] * R(a)) / s, dy = (Y[a] * R(b) + Y[b] * R(a)) / s;
            return dx * dx + dy * dy;
        };
        if (n > 1) X[0] = -R(1), X[1] = R(0);
        if (n > 2) {
            place(1, 0, 2);
            u32 a = 0, b = 1;
            next[0] = prev[2] = 1, next[1] = prev[0] = 2, next[2] = prev[1] = 0;
            for (u32 i = 3; i < n;) {
                place(a, b, i);
                u32 j = next[b], k = prev[a];
                double sj = R(b), sk = R(a);
                bool again = false;
                do {
                    if (sj <= sk) {
                        if (hits(j, i)) { b = j, again = true; break; }
                        sj += R(j), j = next[j];
                    } else {
                        if (hits(k, i)) { a = k, again = true; break; }
                        sk += R(k), k = prev[k];
                    }
                } while (j != next[k]);
                if (again) { next[a] = b, prev[b] = a; continue; }
                prev[i] = a, next[i] = b, next[a] = prev[b] = i;
                b = i++;
                double best = score(a);
                for (u32 q = next[b]; q != b; q = next[q]) if (double s = score(q); s < best) a = q, best = s;
                b = next[a];
            }
        }
        double mx = 0, my = 0, area = 0;
        for (u32 i = 0; i < n; i++) { double w = R(i) * R(i); mx += X[i] * w, my += Y[i] * w, area += w; }
        for (u32 i = 0; i < n; i++) {
            X[i] -= mx / area, Y[i] -= my / area;
            at[c[i]].x = float(X[i]), at[c[i]].y = float(Y[i]);
        }
    }
};
