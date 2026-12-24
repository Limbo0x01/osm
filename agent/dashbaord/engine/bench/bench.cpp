// graph-bench SIZE [DIR]   SIZE: small, medium, large, extreme, stress, or NODES:EDGES
// Builds a synthetic attack surface through the same path as real events and prints what was measured as one JSON line.
// Without DIR it uses a new directory under the temp folder; either way it deletes only the graph that it made.
#include <sys/resource.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <random>

#include "query.hpp"
#include "store.hpp"
#include "synthetic.hpp"

namespace fs = std::filesystem;

// Resident memory: what is the process's own, and pages of mapped files, which the system can drop.
static std::pair<double, double> memory() {
    std::ifstream f("/proc/self/status");
    double anon = 0, file = 0;
    for (std::string k; f >> k;) {
        if (k == "RssAnon:") f >> anon;
        if (k == "RssFile:") f >> file;
    }
    return {anon * 1024, file * 1024};
}
static double cpu() {
    rusage u;
    getrusage(RUSAGE_SELF, &u);
    return double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) + double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6;
}

static double at(std::vector<double>& v, double q) {
    std::sort(v.begin(), v.end());
    return v.empty() ? 0 : v[std::min(v.size() - 1, size_t(q * double(v.size())))] * 1000;
}
static void put(const char* k, double v) { std::printf(",\"%s\":%.6g", k, v); std::fflush(stdout); }

int main(int argc, char** argv) try {
    struct { const char* name; u32 nodes, edges; } sizes[] = {
        {"small", 10'000, 50'000}, {"medium", 100'000, 500'000}, {"large", 1'000'000, 5'000'000}, {"extreme", 5'000'000, 10'000'000}, {"stress", 10'000'000, 30'000'000}};
    u32 N = 0, E = 0;
    std::string size = argc > 1 ? argv[1] : "";
    for (auto& s : sizes) if (size == s.name) N = s.nodes, E = s.edges;
    if (!N && (std::sscanf(size.c_str(), "%u:%u", &N, &E) != 2 || N < 1000 || E < N)) {
        std::fprintf(stderr, "usage: graph-bench small|medium|large|extreme|stress|NODES:EDGES [DIR]   (1000 nodes or more, and no fewer edges)\n");
        return 2;
    }
    fs::path dir = argc > 2 ? fs::path(argv[2]) : fs::temp_directory_path() / ("osm-graph-bench-" + std::to_string(getpid()));
    if (fs::exists(dir)) throw std::runtime_error(dir.string() + " is there already");
    struct Clean { fs::path d; ~Clean() { std::error_code e; fs::remove_all(d, e); } } clean{dir};

    Generator g;
    std::printf("{\"bench\":\"%s\"", size.c_str());
    auto [base_mem, base_file] = memory();
    double engine = 0, c0 = cpu();
    std::vector<double> t;
    auto s = std::make_unique<Store>(dir, Store::Options{false, true, ~0ull});
    auto count = [&](bool edges) { return s->read([&](auto& x) { return edges ? x.edges() : x.nodes(); }); };
    auto w0 = Clock::now();
    u64 records = 0;
    FrameWriter w;
    auto flush = [&] { records += w.records(); double d = g.send(*s, w); engine += d; t.push_back(d); w.clear(); };
    g.fill(N, E, w, flush, [&] { return count(true); });
    put("nodes", count(false)), put("edges", count(true)), put("records", double(records));
    put("ingest_records_per_s", double(records) / engine), put("ingest_s", engine), put("wall_s_with_generator", since(w0)), put("cpu_s_with_generator", cpu() - c0);
    put("frame_4096_p50_ms", at(t, .5)), put("frame_4096_p99_ms", at(t, .99)), put("frame_4096_max_ms", at(t, 1));

    auto t0 = Clock::now();
    s->compact();
    put("compact_rest_s", since(t0));
    { // all edges again: what a compaction of a graph of this size takes, beside readers
        auto [n, e] = s->read([](auto& x) { return std::pair{x.nodes(), x.edges()}; });
        t0 = Clock::now();
        s->read([&, n = n, e = e](auto& x) { return Graph::compact(x, n, e).edges; });
        put("compact_all_s", since(t0));
    }
    double mem = memory().first - base_mem;
    auto [node_b, edge_b, text_b, evid_b] = s->read([](auto& x) {
        double n = x.nodes(), e = x.edges();
        auto idx = [](const HashIndex& h) { return double(h.cur.tags.size() + h.old.tags.size()) * 5; };
        return std::tuple{(double(8 + 4 + 1 + sizeof(Prov) + 8 + 8) * n + double(x.sig.size()) * 8 + idx(x.by_id)) / n,
                          (double(4 + 4 + 1 + sizeof(Prov) + 8) * e + idx(x.by_edge)) / e, double(x.text.size()) / n,
                          (double(x.obs.size() * sizeof(Obs) + x.seen.size() * sizeof(Seen)) + idx(x.by_evid)) / (n + e)};
    });
    put("rss_bytes", mem), put("rss_bytes_per_node_and_edge", mem / (double(N) + E));
    put("bytes_per_node", node_b), put("text_bytes_per_node", text_b), put("bytes_per_edge", edge_b), put("history_bytes_per_row", evid_b);

    t0 = Clock::now();
    s->snapshot();
    put("snapshot_s", since(t0)), put("snapshot_bytes", double(fs::file_size(dir / "snapshot"))), put("log_bytes", double(s->log_size()));

    // Start again from the disk. The page cache is warm; see docs/BENCHMARKS.md.
    s.reset();
    t0 = Clock::now();
    s = std::make_unique<Store>(dir, Store::Options{false, true, ~0ull});
    put("load_snapshot_s", since(t0));
    if (!s->note().empty()) throw std::runtime_error(s->note());
    put("rss_after_load_own_bytes", memory().first), put("rss_after_load_file_bytes", memory().second);

    std::mt19937_64 rnd(7);
    auto timed = [&](const char* name, int n, auto&& f) {
        t.clear();
        auto begin = Clock::now();
        for (int i = 0; i < n && (i < 5 || since(begin) < 4); i++) { auto x = Clock::now(); f(); t.push_back(since(x)); }
        put((std::string(name) + "_p50_ms").c_str(), at(t, .5)), put((std::string(name) + "_p99_ms").c_str(), at(t, .99));
    };
    auto any = [&](int kind) { return g.shape.name(g.shape.pick(kind, N - kPeriod, rnd)); };
    auto ask = [&](const char* op, Args a) { if (query(*s, op, a).empty()) std::abort(); };
    timed("node", 2000, [&] { ask("node", {{"type", "subdomain"}, {"value", any(1)}}); });
    timed("neighbors_1", 2000, [&] { ask("neighbors", {{"type", "subdomain"}, {"value", any(1)}}); });
    timed("neighbors_3_limit_1000", 1000, [&] { ask("neighbors", {{"type", "subdomain"}, {"value", any(1)}, {"depth", "3"}, {"limit", "1000"}}); });
    timed("search_exact", 500, [&] { ask("search", {{"text", any(1)}}); });
    timed("search_part", 500, [&] { auto v = any(6); ask("search", {{"text", v.substr(8, 14)}}); });
    timed("search_common", 200, [&] { ask("search", {{"text", "grafana"}}); });
    timed("search_nothing", 200, [&] { ask("search", {{"text", "zebra-" + std::to_string(rnd() % 1000)}}); });
    timed("search_worst", 30, [&] { ask("search", {{"text", "~"}}); }); // one letter: nothing for the index to go by, so every value is read
    timed("filter_all", 30, [&] { ask("nodes", {{"type", "security_finding"}, {"state", "hypothesis"}, {"since", "4000000000"}}); });
    timed("shared", 500, [&] { ask("shared", {{"type", "subdomain"}, {"value", any(1)}}); });
    timed("risky_tech", 20, [&] { ask("risky_tech", {}); });
    timed("diff", 20, [&] { ask("diff", {{"from", "scan-0"}, {"to", "scan-" + std::to_string(N > 200000)}}); });

    // One new asset with its link per frame, as a scan brings them, and the first query that must see it.
    u32 next = N;
    auto one = [&](bool see) {
        w.clear();
        Rec r = g.rec(w, Op::Node, next);
        g.end(w, r, false, next);
        w.add(r);
        if (g.shape.kind[next % kPeriod]) g.link(w, next);
        g.send(*s, w);
        if (see) ask("node", {{"value", g.shape.name(next)}, {"type", kKinds[g.shape.kind[next % kPeriod]].type}});
        next++;
    };
    timed("update_and_see", 2000, [&] { one(true); });
    { // the same while a client explores
        std::atomic<bool> stop = false;
        std::vector<double> frames;
        std::thread reader([&] {
            std::mt19937_64 r2(8);
            while (!stop) {
                auto x = Clock::now();
                query(*s, "neighbors", {{"type", "subdomain"}, {"value", g.shape.name(g.shape.pick(1, N - kPeriod, r2))}, {"depth", "2"}});
                frames.push_back(since(x));
            }
        });
        timed("update_while_read", 2000, [&] { one(false); });
        stop = true;
        reader.join();
        t = frames;
        put("read_while_updated_p99_ms", at(t, .99)), put("read_while_updated_max_ms", at(t, 1));
    }
    s.reset();
    { // each frame on the disk before it is acknowledged
        s = std::make_unique<Store>(dir, Store::Options{true, true, ~0ull});
        timed("update_durable", 300, [&] { one(false); });
    }
    if (N <= 5'000'000) { // without a snapshot: the whole log
        s.reset();
        fs::remove(dir / "snapshot");
        t0 = Clock::now();
        s = std::make_unique<Store>(dir, Store::Options{false, false, ~0ull});
        put("replay_log_s", since(t0));
        if (!s->note().empty() || count(false) != next) throw std::runtime_error("the log gave another graph: " + s->note());
    }
    std::printf("}\n");
} catch (const std::exception& e) {
    std::fprintf(stderr, "\ngraph-bench: %s\n", e.what());
    return 1;
}
