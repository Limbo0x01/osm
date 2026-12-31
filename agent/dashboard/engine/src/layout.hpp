// Layout says where each node lies, and keeps it there. A node hangs on the one that reached it first; its children lie
// in rings around it. Large ones are packed beside it: with rings, each level of a chain (a.b.c.d.test) would be more than
// twice as wide as the last. Each cluster has some room to grow. A new node takes free room and moves nobody. A cluster that
// outgrows its room moves alone, to a place with more; at the top the smaller neighbors make way for it.
#pragma once
#include <algorithm>
#include <cmath>
#include <cstdio>

#include "graph.hpp"

class Layout {
public:
    struct Place {
        float x, y, r, in, wide, turn; // from the parent; the room; the open ring: inner radius, width, angle used
        float ox = 0, oy = 0;          // the middle of the room and its rings, from the node
        void put(float cx, float cy) { x = cx - ox, y = cy - oy; } // the middle there
    };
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
        bool gone = false; // what isn't the target's comes last: an address that both lead to hangs on the target's host
        auto add = [&](u32 i, u32 p) { met[i - old] = 1, up[i] = p, order.push_back(i); };
        const u32 holds = g.rels.find("CONTAINS");
        auto walk = [&](bool all) {
            for (; walked < order.size(); walked++)
                for (bool in : {false, true})
                    if (gone || !all || look[order[walked]] != 2)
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
        for (bool last : {false, true}) {
            gone = last, walked = old;
            for (bool in : {true, false}) {
                for (u32 i = old; old && i < n; i++) {
                    if (met[i - old]) continue;
                    u32 p = kNone, left = 256;
                    g.each_edge(i, in, [&](u32, u32 o) { if (o < old && (gone || look[o] != 2)) p = std::min(p, o); return --left > 0; });
                    if (p != kNone) add(i, p);
                }
                walk(true);
            }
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
        for (size_t i = n; i-- > old;) {
            u32 p = order[i];
            u32 *b = kids.data() + first[p - old], *e = kids.data() + first[p - old + 1];
            auto& t = types[type[p]];
            const float in = middle(p), used = arrange(b, u32(e - b), p);
            at[p].r = b != e ? used * (used > kLarge ? 1.05f : 1.15f) : root(t) || t == "subdomain" || t == "ip" ? in * 1.8f : in, at[p].in = used;
        }
        kids_.clear(), first_.clear();
        for (u32 c : tops) if (!at[c].x && !at[c].y) put(up[c], c); // else it came along with another
        std::sort(fresh.begin(), fresh.end(), [&](u32 a, u32 c) { return smaller(c, a); });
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
                ok = std::isfinite(p.x + p.y + p.r + p.in + p.wide + p.turn + p.ox + p.oy) && p.r > 0;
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
    static constexpr u64 kMagic = 0x3259414c474f; // "OGLAY2"
    static constexpr float kLarge = 14; // the room of a child from which on they are packed
    std::vector<u32> roots_;
    Place sky_{};
    std::vector<u32> kids_, first_; // the children of all, made when an update first needs them

    bool smaller(u32 a, u32 c) const { return at[a].r != at[c].r ? at[a].r < at[c].r : a < c; }
    float middle(u32 p) const { return size(types[type[p]], cats[type[p]]) * 1.5f; }
    // arrange lays the children of p out anew and returns the radius of the whole. p's place must be set again.
    float arrange(u32* kid, u32 n, u32 p) {
        std::sort(kid, kid + n, [&](u32 a, u32 c) { return smaller(a, c); });
        at[p].ox = at[p].oy = 0;
        if (!n || at[kid[n - 1]].r <= kLarge || n > 20000) return rings(kid, n, middle(p), p);
        std::vector<double> R{middle(p) * 1.02}, X, Y;
        for (u32 i = n; i--;) R.push_back(at[kid[i]].r * 1.02);
        pack(R, X, Y);
        double x = X[1], y = Y[1], r = 0; // the middle of a circle around all: ever smaller steps to what lies farthest out
        for (int k = 1; k <= 200; k++) {
            size_t far = 0;
            r = 0;
            for (size_t i = 0; i < R.size(); i++) if (double d = std::hypot(X[i] - x, Y[i] - y) + R[i]; d > r) r = d, far = i;
            const double d = std::hypot(X[far] - x, Y[far] - y);
            if (k < 200 && d > 0) x += (X[far] - x) / d * (r - R[1]) / (k + 1), y += (Y[far] - y) / d * (r - R[1]) / (k + 1);
        }
        for (u32 i = 0; i < n; i++) at[kid[i]].put(float(X[n - i] - X[0]), float(Y[n - i] - Y[0]));
        at[p].ox = float(x - X[0]), at[p].oy = float(y - Y[0]);
        return float(r);
    }
    // tidy arranges the children of p again if they waste room: each that outgrew its place left a hole.
    bool tidy(u32 p) {
        if (first_.empty()) {
            const size_t n = at.size();
            first_.resize(n + 2), kids_.resize(n);
            for (u32 u : up) if (u != kNone) first_[u + 2]++;
            for (size_t i = 2; i < n + 2; i++) first_[i] += first_[i - 1];
            for (u32 i = 0; i < n; i++) if (up[i] != kNone) kids_[first_[up[i] + 1]++] = i;
        }
        u32* b = kids_.data() + first_[p];
        const u32 n = first_[p + 1] - first_[p];
        const Place was = at[p];
        std::vector<std::pair<u32, Place>> kids;
        for (u32 i = 0; i < n; i++) kids.push_back({b[i], at[b[i]]});
        const float used = arrange(b, n, p);
        if (used * 1.5f > was.in + was.wide) {
            for (auto& [i, q] : kids) at[i] = q;
            at[p] = was;
            return false;
        }
        at[p].in = used, at[p].wide = at[p].turn = 0;
        at[p].put(was.x + was.ox, was.y + was.oy);
        return true;
    }

    // slot takes a piece of the open ring for a circle, or opens the next ring. No two circles of a ring overlap: each has
    // the wedge that it touches.
    static void slot(Place& ring, Place& c, u32 seed) {
        auto wedge = [&] { return 2 * std::asin(std::min(1.f, c.r / (ring.in + ring.wide / 2 + 1e-6f))) * 1.01f; };
        ring.wide = std::max(ring.wide, 2 * c.r); // nothing lies outside of it, so it can get wider
        if (ring.turn + wedge() > kTurn) ring.in += ring.wide * 1.03f, ring.wide = 2 * c.r, ring.turn = 0;
        float a = wedge(), d = ring.in + ring.wide / 2, w = float(seed * 2654435761u >> 16) / 65536 * kTurn + ring.in + ring.turn + a / 2;
        c.put(ring.ox + std::cos(w) * d, ring.oy + std::sin(w) * d);
        ring.turn += a;
    }
    void put(u32 p, u32 c) {
        for (float spare = 1.5f;; spare = 1.15f) { // little for those above, or it would add up
            Place& q = at[p];
            slot(q, at[c], p);
            if (q.in + q.wide <= q.r || (tidy(p) && q.in <= q.r)) return;
            q.r = (q.in + q.wide) * spare; // so that it happens rarely
            if (up[p] == kNone) return widen(p);
            c = p, p = up[p];
        }
    }
    float mx(u32 i) const { return at[i].x + at[i].ox; }
    float my(u32 i) const { return at[i].y + at[i].oy; }
    bool apart(u32 a, u32 b) const { return std::hypot(mx(a) - mx(b), my(a) - my(b)) >= (at[a].r + at[b].r) * .9999f; }
    void widen(u32 p) { // a root needs more room
        sky_.turn = kTurn; // it may reach into the open ring
        std::vector<u32> in_the_way;
        for (u32 q : roots_) if (q != p && !apart(p, q)) in_the_way.push_back(q);
        extent = std::max(extent, reach(p));
        for (u32 q : in_the_way) if (at[q].r > at[p].r) return settle(p);
        for (u32 q : in_the_way) settle(q);
    }
    double reach(u32 p) const { return std::hypot(mx(p), my(p)) + at[p].r; }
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
            p.put(0, 0);
        } else {
            struct Try { float d, x, y; };
            std::vector<Try> all;
            for (u32 q : roots_)
                for (int k = 0; q != c && k < 24; k++) {
                    float w = float(k) * kTurn / 24, d = (at[q].r + p.r) * 1.02f, x = mx(q) + std::cos(w) * d, y = my(q) + std::sin(w) * d;
                    all.push_back({std::hypot(x, y) + p.r, x, y});
                }
            std::sort(all.begin(), all.end(), [](const Try& a, const Try& b) { return a.d < b.d; });
            for (auto& t : all) { // the farthest one is always free
                p.put(t.x, t.y);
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
                at[kid[i]].put(std::cos(w) * d, std::sin(w) * d);
                w += a / 2 + gap;
            }
            inner += 2 * big * 1.03f;
        }
        return inner * (n ? 1.03f : 1);
    }

    // pack lays circles close together, each new one where it is nearest to the middle (Wang et al. 2006, as in d3's
    // packSiblings).
    static void pack(const std::vector<double>& radius, std::vector<double>& X, std::vector<double>& Y) {
        const size_t n = radius.size();
        auto R = [&](u32 i) { return radius[i]; };
        X.assign(n, 0), Y.assign(n, 0);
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
    }
    void pack(const std::vector<u32>& c) { // roots
        std::vector<double> R, X, Y;
        for (u32 i : c) R.push_back(at[i].r * 1.04);
        pack(R, X, Y);
        double x = 0, y = 0, area = 0;
        for (size_t i = 0; i < c.size(); i++) { double w = R[i] * R[i]; x += X[i] * w, y += Y[i] * w, area += w; }
        for (size_t i = 0; i < c.size(); i++) at[c[i]].put(float(X[i] - x / area), float(Y[i] - y / area));
    }
};
