#include <cstdio>
#include <set>

#include "../bench/synthetic.hpp"
#include "picture.hpp"
#define CHECK(x) ((x) ? void() : (std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x), std::exit(1)))

// Nobody's room reaches into the room of another child of the same parent, or out of the parent's.
static void check_rooms(const Layout& l) {
    std::vector<std::vector<u32>> kids(l.at.size() + 1);
    for (u32 i : l.order) kids[l.up[i] == kNone ? l.at.size() : l.up[i]].push_back(i);
    for (size_t p = 0; p < kids.size(); p++) {
        auto& k = kids[p];
        const float ox = p == l.at.size() ? 0 : l.at[p].ox, oy = p == l.at.size() ? 0 : l.at[p].oy; // rooms lie around their middles
        auto X = [&](u32 i) { return l.at[i].x + l.at[i].ox - ox; };
        auto Y = [&](u32 i) { return l.at[i].y + l.at[i].oy - oy; };
        auto d = [&](u32 i) { return std::hypot(X(i), Y(i)); };
        std::sort(k.begin(), k.end(), [&](u32 a, u32 b) { return d(a) - l.at[a].r < d(b) - l.at[b].r; });
        for (size_t a = 0; a < k.size(); a++) {
            const auto& A = l.at[k[a]];
            CHECK(p == l.at.size() || d(k[a]) + A.r <= l.at[p].r * 1.001);
            for (size_t b = a + 1; b < k.size() && d(k[b]) - l.at[k[b]].r < d(k[a]) + A.r; b++) {
                const auto& B = l.at[k[b]];
                CHECK(std::hypot(X(k[a]) - X(k[b]), Y(k[a]) - Y(k[b])) > (A.r + B.r) * .995);
            }
        }
    }
}

// A graph that grows while it is drawn: what lies there stays there.
static void grows() {
    Graph g;
    Layout l;
    std::mt19937 rnd(7);
    u64 seq = 0, moved = 0, could = 0;
    u32 hosts = 0, worst = 0;
    const std::string file = "/tmp/osm-layout-" + std::to_string(getpid());
    for (int round = 0; round < 400; round++) {
        FrameWriter w;
        u32 src = w.str("t"), sub = w.str("subdomain"), dom = w.str("domain"), ip = w.str("ip"), has = w.str("CONTAINS"), res = w.str("RESOLVES_TO");
        auto edge = [&](u32 at, std::string a, u32 rel, u32 bt, std::string b) { w.add({Op::Edge, 0, State::Observed, 90, at, w.str(a), bt, w.str(b), rel, src, 0, 0, 1798100000}); };
        for (u32 k = rnd() % 12; k--; hosts++) {
            std::string h = "h" + std::to_string(hosts), d = "d" + std::to_string(rnd() % 3 ? 0 : rnd() % (round / 4 + 1));
            edge(dom, d, has, sub, h);
            edge(sub, h, res, ip, "own" + h), edge(ip, "own" + h, w.str("BELONGS_TO"), w.str("asn"), "AS1"); // a hub that all addresses lead to
            if (hosts > 9 && rnd() % 4 == 0) edge(dom, "d0", w.str("RELATED_TO"), sub, "h" + std::to_string(hosts + 1)), edge(dom, d, has, sub, "h" + std::to_string(hosts + 1)), hosts++;
            if (hosts > 9) edge(sub, "h" + std::to_string(rnd() % hosts), res, ip, "ip" + std::to_string(rnd() % 3000)); // of a host that is there already
        }
        if (!w.records()) continue;
        auto b = w.finish(1, ++seq);
        std::vector<u64> buf(b.size() / 8 + 1);
        std::memcpy(buf.data(), b.data(), b.size());
        Frame f;
        CHECK(f.parse(reinterpret_cast<const char*>(buf.data()), b.size()).empty() && g.check(f).empty());
        g.apply(f);
        auto before = l.at;
        l.update(g);
        u32 m = 0;
        for (size_t i = 0; i < before.size(); i++) m += before[i].x != l.at[i].x || before[i].y != l.at[i].y;
        moved += m, could += before.size(), worst = std::max(worst, m);
        if (round % 40 == 0) check_rooms(l);
        for (u32 e = 0; round % 40 == 0 && e < g.edges(); e++) // a host lies at what contains it, whatever else leads there
            if (g.rels.names[g.rel[e]] == "CONTAINS") CHECK(l.up[g.dst[e]] == g.src[e]);
        if (round == 200) { // and over a restart
            l.save(file, g.id[g.nodes() - 1]);
            Layout again;
            CHECK(again.load(file, g));
            again.update(g);
            for (size_t i = 0; i < l.at.size(); i++) CHECK(again.at[i].x == l.at[i].x && again.at[i].y == l.at[i].y && again.up[i] == l.up[i]);
            l = again;
            CHECK(!again.load(file, Graph())); // of another graph
            CHECK(truncate(file.c_str(), 1000) == 0 && !again.load(file, g) && again.at.empty());
            std::remove(file.c_str());
        }
    }
    check_rooms(l);
    Layout whole; // the same graph laid out at once
    whole.update(g);
    std::printf("grown, it is %.1f times as wide as laid out at once\n", l.extent / whole.extent);
    CHECK(l.extent < whole.extent * 3);
    std::printf("%u nodes came in small steps: %.3f%% of the others moved by a step, %u at most\n", g.nodes(), 100. * double(moved) / double(could), worst);
    CHECK(moved * 200 < could);
}

// Names many levels deep, as wildcards give them, at once and one after the other: a chain must not double at each level.
// And an address that a vendor's domain and the target's host lead to hangs on the host.
static void deep() {
    for (bool slowly : {false, true}) {
        Graph g;
        Layout l;
        u64 seq = 0;
        FrameWriter w;
        auto send = [&] {
            auto b = w.finish(1, ++seq);
            std::vector<u64> buf(b.size() / 8 + 1);
            std::memcpy(buf.data(), b.data(), b.size());
            Frame f;
            CHECK(f.parse(reinterpret_cast<const char*>(buf.data()), b.size()).empty() && g.check(f).empty());
            g.apply(f), l.update(g), w.clear();
        };
        auto edge = [&](const char* at, const std::string& a, const char* rel, const char* bt, const std::string& b) {
            w.add({Op::Edge, 0, State::Observed, 90, w.str(at), w.str(a), w.str(bt), w.str(b), w.str(rel), w.str("t"), 0, 0, 1798100000});
        };
        auto node = [&](const char* t, const std::string& a, Status s) { w.add({Op::Node, u8(s), State::Observed, 90, w.str(t), w.str(a), 0, 0, 0, w.str("t"), 0, 0, 1798100000}); };
        node("domain", "vendor.test", Status::Refuted), node("domain", "acme.test", Status::Active);
        edge("domain", "vendor.test", "RESOLVES_TO", "ip", "192.0.2.1");
        edge("domain", "acme.test", "CONTAINS", "subdomain", "m.acme.test"), edge("subdomain", "m.acme.test", "RESOLVES_TO", "ip", "192.0.2.1");
        std::string up = "vendor.test";
        for (int i = 0; i < 25; i++) {
            const std::string n = "a." + up;
            edge(i ? "subdomain" : "domain", up, "CONTAINS", "subdomain", n), edge(i ? "subdomain" : "domain", up, "CONTAINS", "subdomain", "b." + up);
            if (slowly) send();
            up = n;
        }
        send();
        check_rooms(l);
        std::printf("25 names deep, %s: %.0f wide\n", slowly ? "one after the other" : "at once", l.extent);
        CHECK(l.extent < 3000); // 25 times 2.4 would be 3 billion
        u32 ip = kNone, host = kNone;
        for (u32 i = 0; i < g.nodes(); i++) if (g.value(i) == "192.0.2.1") ip = i; else if (g.value(i) == "m.acme.test") host = i;
        CHECK(l.up[ip] == host);
    }
}

int main() {
    grows();
    deep();
    Graph g;
    Generator gen;
    FrameWriter w;
    u64 seq = 0;
    std::vector<u64> buf;
    gen.fill(20000, 100000, w, [&] {
        auto b = w.finish(1, ++seq);
        buf.assign(b.size() / 8 + 1, 0);
        std::memcpy(buf.data(), b.data(), b.size());
        Frame f;
        CHECK(f.parse(reinterpret_cast<const char*>(buf.data()), b.size()).empty());
        g.apply(f);
        w.clear();
    }, [&] { return g.edges(); });
    View v, again;
    Layout l, l2;
    l.update(g), l2.update(g);
    check_rooms(l);
    v.build(l), again.build(l2);
    const u32 n = g.nodes();
    CHECK(std::set<u32>(v.row.begin(), v.row.end()).size() == n);
    for (u32 i = 0; i < n; i++) {
        CHECK(v.rank[v.row[i]] == i && v.spot[i].x > 0 && v.spot[i].x < 1 && v.spot[i].y > 0 && v.spot[i].y < 1);
        CHECK(v.spot[i].x == again.spot[i].x && v.spot[i].y == again.spot[i].y); // the same graph, the same picture
    }
    // No node lies on another.
    Camera c;
    for (u32 i = 0; i < n; i++) {
        double r = 4 * v.unit() * 2;
        for (auto run : v.runs(View::kLevels, v.spot[i].x - r, v.spot[i].y - r, v.spot[i].x + r, v.spot[i].y + r))
            for (u32 k = run.from; k < run.to; k++)
                CHECK(k == i || std::hypot(v.spot[i].x - v.spot[k].x, v.spot[i].y - v.spot[k].y) > (v.spot[i].r + v.spot[k].r) * .98);
        c.x = v.spot[i].x, c.y = v.spot[i].y, c.scale = 10 / v.unit(), c.w = 800, c.h = 600;
        CHECK(v.pick(c, 400, 300) == i);
    }
    // A large node is drawn with 30 pixels at most, however near it is, and beside those there is nothing to pick.
    const u32 root = u32(std::find(v.parent.begin(), v.parent.end(), kNone) - v.parent.begin());
    c.x = v.spot[root].x, c.y = v.spot[root].y, c.scale = 100 / v.spot[root].r;
    CHECK(v.pick(c, 428, 300) == root && v.pick(c, 440, 300) == kNone);
    // The runs of a view hold every node in it, once, and little more.
    std::mt19937 rnd(1);
    for (int k = 0; k < 500; k++) {
        double x = rnd() % 1000 / 1000., y = rnd() % 1000 / 1000., s = std::pow(.5, rnd() % 9);
        std::vector<char> in(n);
        for (auto r : v.runs(View::kLevels, x, y, x + s, y + s * .6)) for (u32 i = r.from; i < r.to; i++) CHECK(!in[i]), in[i] = 1;
        for (u32 i = 0; i < n; i++) CHECK(in[i] || !(v.spot[i].x >= x && v.spot[i].x <= x + s && v.spot[i].y >= y && v.spot[i].y <= y + s * .6));
    }
    // The budget holds at every zoom.
    for (double s = 300; s < 40 / v.unit(); s *= 1.7) {
        c = {.5, .5, s, 1920, 1080};
        auto sc = v.compose(g, c, 1e6);
        CHECK(sc.pixels < 1.02e6 && sc.labels.size() <= 90);
    }
    // What a viewer gets fits its head, whatever it asks.
    for (double s : {1e-9, 1., 1e3, 1e12})
        for (u32 flags : {0u, u32(kPick), u32(kCoarse)}) {
            auto out = compose(g, v, {0, 0, s, 1e6, 0, 0, 12345, 0, 1920, 1080, flags, 0});
            SceneHead h;
            std::memcpy(&h, out.data(), sizeof h);
            CHECK(out.size() == sizeof h + h.spots * sizeof(Spot) + (h.lines + h.links) * sizeof(Line) + h.words * sizeof(Word) + h.text);
        }
    for (Ask bad : {Ask{NAN, 0, 1, 1, 0, 0, 0, 0, 9, 9}, Ask{0, 0, 0, 1, 0, 0, 0, 0, 9, 9}, Ask{0, 0, 1, 1, 0, 0, 0, 0, -1, 9}, Ask{0, 0, 1, 1, 0, 0, 0, 0, 1 << 30, 9}}) {
        bool refused = false;
        try { compose(g, v, bad); } catch (const std::invalid_argument&) { refused = true; }
        CHECK(refused);
    }
    std::printf("ok\n");
}
