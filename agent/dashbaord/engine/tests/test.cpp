#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <random>
#include <set>

#include "query.hpp"
#include "store.hpp"

namespace fs = std::filesystem;
static int checks = 0;
#define CHECK(x) (checks++, (x) ? void() : (std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x), std::exit(1)))

static std::string tmp;
static std::string fresh(const char* n) { auto d = tmp + "/" + n; fs::remove_all(d); return d; }
constexpr u32 T0 = 1798100000;

struct W {
    FrameWriter f;
    u32 time = T0;
    std::string source = "crtsh", scan = "s1", evid = "";
    Rec rec(Op op, State st = State::Observed, Status status = Status::Active) {
        return {op, u8(status), st, 100, 0, 0, 0, 0, 0, f.str(source), f.str(scan), f.str(evid), time};
    }
    W& node(const char* t, std::string v, State st = State::Observed, Status status = Status::Active) {
        Rec r = rec(Op::Node, st, status);
        r.a_type = f.str(t), r.a = f.str(v);
        f.add(r);
        return *this;
    }
    W& edge(const char* t, std::string v, const char* rel, const char* t2, std::string v2, State st = State::Observed, Status status = Status::Active) {
        Rec r = rec(Op::Edge, st, status);
        r.a_type = f.str(t), r.a = f.str(v), r.rel = f.str(rel), r.b_type = f.str(t2), r.b = f.str(v2);
        f.add(r);
        return *this;
    }
    W& three(Op op, const char* t, std::string a, std::string b, std::string c, u8 status = 0) {
        Rec r = rec(op);
        r.status = status, r.a_type = f.str(t), r.a = f.str(a), r.b = f.str(b), r.rel = f.str(c);
        f.add(r);
        return *this;
    }
};
static u64 send(Store& s, const FrameWriter& f, u64 seq, u64 producer = 7) {
    auto b = f.finish(producer, seq);
    std::vector<u64> a(b.size() / 8 + 1);
    std::memcpy(a.data(), b.data(), b.size());
    return s.ingest(reinterpret_cast<const char*>(a.data()), b.size());
}
static bool refused(Store& s, const FrameWriter& f) {
    try { send(s, f, 1000000, 99); } catch (const BadFrame&) { return true; }
    return false;
}
static std::string ask(const Store& s, const char* op, Args a = {}) { return query(s, op, a); }
static bool has(const std::string& s, std::string_view x) { return s.find(x) != s.npos; }
static u32 nodes(const Store& s) { return s.read([](auto& g) { return g.nodes(); }); }
static u32 edges(const Store& s) { return s.read([](auto& g) { return g.edges(); }); }
constexpr Store::Options kCrash{false, false, 0}; // closes without a snapshot, like a crash

static void index_test() {
    HashIndex x;
    std::vector<u64> keys(300000);
    std::mt19937_64 rnd(1);
    for (u32 i = 0; i < keys.size(); i++) {
        keys[i] = rnd();
        x.insert(keys[i], i, [&](u32 r) { return keys[r]; });
        u32 j = u32(rnd() % (i + 1)); // also while it grows
        CHECK(x.find(keys[j], [&](u32 r) { return keys[r] == keys[j]; }) == j);
    }
    for (u32 i = 0; i < keys.size(); i++) CHECK(x.find(keys[i], [&](u32 r) { return keys[r] == keys[i]; }) == i);
    CHECK(x.find(12345, [&](u32 r) { return keys[r] == 12345; }) == kNone);
}

static void collision_test() { // 6-bit IDs collide all the time
    Graph g(0x3f);
    W w;
    for (int i = 0; i < 40; i++) w.node("domain", "d" + std::to_string(i));
    auto b = w.f.finish(1, 1);
    Frame f;
    CHECK(f.parse(b.data(), b.size()).empty());
    g.apply(f);
    g.apply(f);
    CHECK(g.nodes() == 40);
    std::set<u64> ids;
    for (u32 n = 0; n < 40; n++) {
        ids.insert(g.id[n]);
        CHECK(g.find(g.types.find("domain"), "d" + std::to_string(n)) == n);
    }
    CHECK(ids.size() == 40 && !ids.contains(0));
}

static void dedup_test() {
    Store s(fresh("dedup"), kCrash);
    W a;
    a.evid = "step1";
    a.node("domain", "acme.test").edge("subdomain", "api.acme.test", "BELONGS_TO", "domain", "acme.test");
    u64 at = send(s, a.f, 1);
    CHECK(send(s, a.f, 1) == at); // the same frame again: not even in the log
    CHECK(send(s, a.f, 2) > at);  // the same facts in another frame
    CHECK(nodes(s) == 2 && edges(s) == 1);
    CHECK(s.read([](auto& g) { return g.obs.size(); }) == 0);

    W b; // another source, earlier and in another scan
    b.source = "dns", b.scan = "s0", b.time = T0 - 500;
    b.node("domain", "acme.test");
    send(s, b.f, 3);
    s.read([](auto& g) {
        const Prov& p = g.nprov[0];
        CHECK(p.first == T0 - 500 && p.last == T0 && g.scans.names[p.scan] == "s1");
        int n = 0;
        g.statements(p, [&](auto&) { n++; });
        CHECK(n == 2);
        CHECK(g.seen_in(g.scans.find("s0"), false).size() == 1);
        CHECK(g.seen_in(g.scans.find("s1"), false).size() == 2);
        return 0;
    });
}

static void state_test() {
    Store s(fresh("state"), kCrash);
    auto edge = [](u32 t, State st, Status status, std::string src) {
        W w;
        w.time = T0 + t, w.source = src, w.evid = "e" + std::to_string(t);
        w.edge("domain", "a.test", "BELONGS_TO", "organization", "Acme", st, status);
        return w;
    };
    auto prov = [&] { return s.read([](auto& g) { return g.eprov[0]; }); };
    send(s, edge(0, State::Hypothesis, Status::Active, "agent").f, 1);
    CHECK(prov().state() == State::Hypothesis);
    CHECK(has(ask(s, "edges", {{"state", "unverified"}}), "\"state\":\"hypothesis\""));
    send(s, edge(1, State::Hypothesis, Status::Refuted, "agent").f, 2);
    CHECK(prov().status() == Status::Refuted);
    send(s, edge(2, State::Hypothesis, Status::Active, "rule").f, 3); // supposing it again proves nothing
    CHECK(prov().status() == Status::Refuted);
    CHECK(!has(ask(s, "neighbors", {{"value", "a.test"}}), "Acme"));
    send(s, edge(3, State::Observed, Status::Active, "tenant").f, 4);
    CHECK(prov().status() == Status::Active && prov().state() == State::Observed);
    send(s, edge(4, State::Inferred, Status::Active, "rule").f, 5); // a weaker word doesn't take it back
    CHECK(prov().state() == State::Observed);
    CHECK(s.read([](auto& g) { return g.string(g.eprov[0].evid) == "e3"; }));
    int n = 0;
    s.read([&](auto& g) { for (size_t i = 0; i < g.changes.size(); i++) n += g.changes[i].edge; return 0; });
    CHECK(n == 3); // refuted, active again, observed
    n = 0;
    s.read([&](auto& g) { g.statements(g.eprov[0], [&](auto&) { n++; }); return 0; });
    CHECK(n == 5); // all of them are kept

    // An edge doesn't confirm what somebody only supposes about a node, and doesn't bring back what was refuted.
    auto about = [&](std::string v, State st, Status status, u64 seq) {
        W w;
        w.f.add({Op::Node, u8(status), st, 40, w.f.str("domain"), w.f.str(v), 0, 0, 0, w.f.str("rule"), w.f.str("s1"), 0, T0});
        send(s, w.f, seq);
    };
    about("maybe.test", State::Hypothesis, Status::Active, 6), about("not.test", State::Observed, Status::Refuted, 7);
    W w;
    w.time = T0 + 9, w.scan = "s2";
    w.edge("domain", "maybe.test", "RELATED_TO", "domain", "not.test").edge("domain", "maybe.test", "CONTAINS", "subdomain", "a.maybe.test");
    send(s, w.f, 8);
    auto of = [&](const char* t, const char* v) { return s.read([&](auto& g) { return g.nprov[g.find(g.types.find(t), v)]; }); };
    CHECK(of("domain", "maybe.test").state() == State::Hypothesis && of("domain", "maybe.test").last == T0 + 9);
    CHECK(of("domain", "not.test").status() == Status::Refuted);
    CHECK(of("subdomain", "a.maybe.test").state() == State::Observed);
    CHECK(s.read([](auto& g) { return g.seen_in(g.scans.find("s2"), false).size(); }) == 3);
    about("maybe.test", State::Observed, Status::Active, 9);
    CHECK(of("domain", "maybe.test").state() == State::Observed);
}

static void bad_test() {
    Store s(fresh("bad"), kCrash);
    CHECK(refused(s, W().node("subdomian", "x").f));
    CHECK(refused(s, W().node("domain", "").f));
    CHECK(refused(s, W().edge("domain", "x", "LIKES", "domain", "y").f));
    CHECK(refused(s, W().edge("domain", "x", "HOSTS", "domain", "x").f));
    CHECK(refused(s, W().three(Op::NodeType, "", "no spaces", "", "").f));
    W t;
    t.time = 0;
    CHECK(refused(s, t.node("domain", "x").f));
    CHECK(nodes(s) == 0 && s.log_size() == 0);
    // A type of the client's own, in the frame that needs it.
    send(s, W().three(Op::NodeType, "", "queue", "cloud", "").three(Op::EdgeType, "", "FEEDS", "", "").edge("queue", "q1", "FEEDS", "service", "s").f, 1);
    CHECK(nodes(s) == 2);

    // Any bytes at all: refused or taken, never out of bounds (run with SANITIZE=address,undefined).
    std::string good = W().node("domain", "acme.test").edge("domain", "a", "HOSTS", "ip", "b").three(Op::Prop, "domain", "a", "k", "v").f.finish(3, 1);
    std::mt19937 rnd(5);
    for (int i = 0; i < 20000; i++) {
        std::string b = good;
        for (u32 k = rnd() % 4 + 1; k; k--) b[rnd() % b.size()] = char(rnd() % 3 ? rnd() % 16 : rnd());
        if (rnd() % 4 == 0) b.resize(rnd() % b.size());
        auto buf = std::make_unique<u64[]>(b.size() / 8 + 1);
        std::memcpy(buf.get(), b.data(), b.size());
        try { s.ingest(reinterpret_cast<const char*>(buf.get()), b.size()); } catch (const BadFrame&) {}
    }
    std::string odd("a\"\\\x01\xff\xc3\xa9", 7);
    send(s, W().node("url", odd).f, 1, 4242);
    CHECK(has(ask(s, "search", {{"text", "a\""}}), "a\\\"\\\\\\u0001\xef\xbf\xbd\xc3\xa9"));
}

// The adjacency must be that of a plain map, through additions, compactions and restarts.
static void model_test() {
    auto dir = fresh("model");
    auto s = std::make_unique<Store>(dir, kCrash);
    std::map<std::string, std::multiset<std::string>> out, in;
    std::set<std::string> known;
    std::mt19937 rnd(2);
    for (int round = 1; round <= 60; round++) {
        W w;
        for (int i = 0; i < 200; i++) {
            std::string a = "h" + std::to_string(rnd() % 300), b = "h" + std::to_string(rnd() % 300);
            const char* rel = rnd() % 2 ? "HOSTS" : "USES";
            if (a == b) continue;
            w.edge("host", a, rel, "host", b);
            if (known.insert(a + " " + rel + " " + b).second) out[a].insert(b), in[b].insert(a);
        }
        send(*s, w.f, u64(round));
        if (round % 7 == 0) s->compact();
        if (round % 13 == 0) s->snapshot();
        if (round % 10 == 0) s.reset(), s = std::make_unique<Store>(dir, kCrash);
        CHECK(s->note().empty());
        s->read([&](auto& g) {
            CHECK(g.edges() == known.size());
            for (u32 n = 0; n < g.nodes(); n++)
                for (bool inward : {false, true}) {
                    std::multiset<std::string> got;
                    g.each_edge(n, inward, [&](u32, u32 o) { got.insert(std::string(g.value(o))); return true; });
                    CHECK(got == (inward ? in : out)[std::string(g.value(n))]);
                }
            return 0;
        });
    }
}

static void recovery_test() {
    auto dir = fresh("recovery");
    auto put = [](Store& s, int from, int to) {
        for (int i = from; i < to; i++) {
            W w;
            w.scan = "scan" + std::to_string(i / 100);
            w.edge("subdomain", "h" + std::to_string(i) + ".acme.test", "RESOLVES_TO", "ip", "10.0.0." + std::to_string(i % 200));
            w.three(Op::Prop, "subdomain", "h" + std::to_string(i) + ".acme.test", "title", "Page " + std::to_string(i));
            send(s, w.f, u64(i) + 1);
        }
    };
    auto whole = [](const Store& s, int n) {
        CHECK(edges(s) == u32(n));
        for (int i : {0, n / 2, n - 1}) CHECK(has(ask(s, "node", {{"value", "h" + std::to_string(i) + ".acme.test"}}), "Page " + std::to_string(i) + "\""));
    };
    { Store s(dir, kCrash); put(s, 0, 250); }
    { Store s(dir, kCrash); CHECK(s.note().empty()); whole(s, 250); s.snapshot(); put(s, 250, 400); } // log only, then a snapshot and more
    { Store s(dir, kCrash); CHECK(s.note().empty()); whole(s, 400); put(s, 0, 400); whole(s, 400); }   // a producer that sends all again
    { Store s(dir); }                                                                                 // a normal end writes a snapshot
    fs::remove(dir + "/meta.db"); // comes back from the log
    u64 size;
    { Store s(dir, kCrash); CHECK(s.note().empty()); whole(s, 400); size = s.log_size(); put(s, 400, 402); }

    { std::fstream f(dir + "/log", std::ios::in | std::ios::out | std::ios::binary); f.seekp(0, std::ios::end); f.write("OGLG half an entry", 18); }
    { Store s(dir, kCrash); CHECK(has(s.note(), "cut off")); whole(s, 402); put(s, 402, 410); }
    { Store s(dir, kCrash); CHECK(s.note().empty()); whole(s, 410); }

    { std::fstream f(dir + "/log", std::ios::in | std::ios::out | std::ios::binary); f.seekp(long(size) + 40); f.write("XXXX", 4); }
    { Store s(dir, kCrash); CHECK(has(s.note(), "damaged") && s.log_size() == size); whole(s, 400); put(s, 400, 410); whole(s, 410); s.snapshot(); }

    fs::resize_file(dir + "/snapshot", 100000);
    { Store s(dir, kCrash); CHECK(has(s.note(), "snapshot")); whole(s, 410); CHECK(fs::exists(dir + "/snapshot.bad")); }
    {
        Store s(dir, kCrash);
        bool second = false;
        try { Store t(dir, kCrash); } catch (const std::exception&) { second = true; }
        CHECK(second);
    }
}

static void query_test() {
    Store s(fresh("query"), kCrash);
    W a;
    a.edge("subdomain", "API.acme.test", "RESOLVES_TO", "ip", "10.0.0.1").edge("subdomain", "shop.acme.test", "RESOLVES_TO", "ip", "10.0.0.1");
    a.edge("subdomain", "API.acme.test", "USES", "web_server", "nginx 1.2").edge("subdomain", "API.acme.test", "AFFECTED_BY", "vulnerability", "CVE-2020-1", State::Hypothesis);
    a.edge("subdomain", "old.acme.test", "RESOLVES_TO", "ip", "10.0.0.9");
    a.three(Op::Scan, "", "s1", "acme.test", "").three(Op::Evidence, "", "ev1", "http", "evidence/ev1");
    send(s, a.f, 1);
    W b;
    b.scan = "s2", b.time = T0 + 1000;
    b.edge("subdomain", "API.acme.test", "RESOLVES_TO", "ip", "10.0.0.2").node("subdomain", "new.acme.test");
    b.node("subdomain", "old.acme.test", State::Observed, Status::Removed).three(Op::Scan, "", "s2", "acme.test", "", 1);
    send(s, b.f, 2);

    auto r = ask(s, "search", {{"text", "api.ACME"}});
    CHECK(has(r, "API.acme.test") && !has(r, "shop"));
    CHECK(!has(ask(s, "search", {{"text", "acme.testx"}}), "acme"));
    CHECK(has(ask(s, "search", {{"text", "s"}, {"type", "subdomain"}}), "shop"));
    r = ask(s, "shared", {{"value", "API.acme.test"}});
    CHECK(has(r, "shop.acme.test") && !has(r, "old.acme.test") && !has(r, "nginx"));
    r = ask(s, "neighbors", {{"value", "shop.acme.test"}, {"depth", "2"}});
    CHECK(has(r, "10.0.0.1") && has(r, "API.acme.test") && !has(r, "nginx"));
    CHECK(has(ask(s, "neighbors", {{"value", "shop.acme.test"}, {"depth", "3"}, {"to_type", "web_server"}}), "nginx"));
    CHECK(has(ask(s, "neighbors", {{"value", "API.acme.test"}, {"limit", "1"}}), "\"more\":true"));
    CHECK(!has(ask(s, "neighbors", {{"value", "10.0.0.9"}}), "old.acme.test")); // removed
    r = ask(s, "diff", {{"from", "s1"}, {"to", "s2"}});
    CHECK(has(r, "\"new_nodes_total\":2") && has(r, "\"new_edges_total\":1") && has(r, "\"not_seen_again_edges_total\":5") && has(r, "\"to\":\"removed\""));
    CHECK(has(ask(s, "risky_tech"), "\"affected_assets\":1,\"of_them_observed\":0"));
    CHECK(has(ask(s, "nodes", {{"status", "removed"}}), "old.acme.test"));
    CHECK(has(ask(s, "nodes", {{"scan", "s2"}, {"type", "ip"}}), "10.0.0.2"));
    r = ask(s, "nodes", {{"limit", "3"}});
    CHECK(has(r, "\"next\":3") && has(ask(s, "nodes", {{"after", "3"}, {"limit", "1"}}), "\"next\":4"));
    r = ask(s, "scans");
    CHECK(has(r, "\"status\":\"done\"") && has(r, "\"status\":\"running\""));
    CHECK(has(ask(s, "evidence", {{"id", "ev1"}}), "evidence/ev1"));
    for (Args x : {Args{{"tpye", "ip"}}, Args{{"type", "nope"}}, Args{{"limit", "x"}}, Args{{"scan", "s9"}}}) {
        bool threw = false;
        try { ask(s, "nodes", x); } catch (const std::invalid_argument&) { threw = true; }
        CHECK(threw);
    }
}

// Readers, a writer, compactions and snapshots at once (run with SANITIZE=thread).
static void threads_test() {
    Store s(fresh("threads"), {false, true, 1 << 20});
    std::atomic<bool> stop = false;
    std::vector<std::thread> ts;
    for (int i = 0; i < 3; i++)
        ts.emplace_back([&, i] {
            for (std::mt19937 rnd(u32(i) + 9); !stop;) {
                auto v = "h" + std::to_string(rnd() % 5000);
                try { ask(s, "neighbors", {{"value", v}, {"depth", "2"}}); ask(s, "node", {{"value", v}}); } catch (const std::invalid_argument&) {}
                ask(s, "search", {{"text", v}});
            }
        });
    ts.emplace_back([&] { while (!stop) s.compact(), std::this_thread::sleep_for(std::chrono::milliseconds(3)); });
    std::mt19937 rnd(3);
    for (int i = 1; i <= 300; i++) {
        W w;
        for (int k = 0; k < 100; k++) w.edge("host", "h" + std::to_string(rnd() % 5000), "CONNECTS_TO", "ip", "i" + std::to_string(rnd() % 5000));
        send(s, w.three(Op::Prop, "host", "h1", "round", std::to_string(i)).f, u64(i));
    }
    stop = true;
    for (auto& t : ts) t.join();
    CHECK(edges(s) > 20000);
}

int main(int argc, char** argv) { // the names of the tests to run, or none for all
    tmp = (fs::temp_directory_path() / ("osm-graph-test-" + std::to_string(getpid()))).string();
    std::map<std::string, void (*)()> tests{{"index", index_test}, {"collision", collision_test}, {"dedup", dedup_test}, {"state", state_test}, {"bad", bad_test},
                                            {"model", model_test}, {"recovery", recovery_test}, {"query", query_test}, {"threads", threads_test}};
    if (argc == 1) for (auto& t : tests) t.second();
    for (int i = 1; i < argc; i++) tests.at(argv[i])();
    fs::remove_all(tmp);
    std::printf("ok, %d checks\n", checks);
}
