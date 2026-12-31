#include "query.hpp"

#include <algorithm>
#include <charconv>
#include <deque>
#include <unordered_set>

#include "store.hpp"

namespace {

using Bad = std::invalid_argument;

// ---- JSON out

class Json {
public:
    std::string s;
    Json& open(char c) { comma(); s += c; first_ = true; return *this; }
    Json& close(char c) { s += c; first_ = false; return *this; }
    Json& key(std::string_view k) { str(k); s += ':'; first_ = true; return *this; }
    Json& num(u64 v) { comma(); s += std::to_string(v); return *this; }
    Json& flag(bool v) { comma(); s += v ? "true" : "false"; return *this; }
    // Values come from the outside and can be any bytes; what is not UTF-8 becomes U+FFFD.
    Json& str(std::string_view v) {
        comma();
        s += '"';
        for (size_t i = 0; i < v.size();) {
            u8 c = u8(v[i]);
            if (c == '"' || c == '\\') { s += '\\'; s += char(c); i++; }
            else if (c < 0x20 || c == 0x7f) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); s += b; i++; }
            else if (c < 0x80) { s += char(c); i++; }
            else if (size_t n = utf8(v.substr(i))) { s += v.substr(i, n); i += n; }
            else { s += "\xef\xbf\xbd"; i++; }
        }
        s += '"';
        return *this;
    }

private:
    bool first_ = true;
    void comma() { if (!first_) s += ','; first_ = false; }
    static size_t utf8(std::string_view v) {
        u8 c = u8(v[0]);
        size_t n = c >= 0xc2 && c < 0xe0 ? 2 : c >= 0xe0 && c < 0xf0 ? 3 : c >= 0xf0 && c < 0xf5 ? 4 : 0;
        if (!n || v.size() < n) return 0;
        for (size_t i = 1; i < n; i++) if ((u8(v[i]) & 0xc0) != 0x80) return 0;
        u8 d = u8(v[1]);
        if ((c == 0xe0 && d < 0xa0) || (c == 0xed && d > 0x9f) || (c == 0xf0 && d < 0x90) || (c == 0xf4 && d > 0x8f)) return 0;
        return n;
    }
};

constexpr const char* kStatus[] = {"active", "removed", "refuted"};
constexpr const char* kState[] = {"observed", "inferred", "hypothesis"};

std::string hex(u64 v) { char b[17]; std::snprintf(b, sizeof b, "%016llx", (unsigned long long)v); return b; }

void prov_json(const Graph& g, const Prov& p, Json& j) {
    j.key("state").str(kState[u8(p.state())]).key("confidence").num(p.conf).key("status").str(kStatus[u8(p.status())]);
    j.key("source").str(g.sources.names[p.source]).key("scan").str(g.scans.names[p.scan]);
    j.key("first_seen").num(p.first).key("last_seen").num(p.last);
    if (p.evid) j.key("evidence").str(g.string(p.evid));
}
void node_json(const Graph& g, u32 n, Json& j) {
    j.open('{').key("id").str(hex(g.id[n])).key("type").str(g.types.names[g.type[n]]).key("value").str(g.value(n));
    prov_json(g, g.nprov[n], j);
    j.close('}');
}
void edge_json(const Graph& g, u32 e, Json& j) {
    u32 a = g.src[e], b = g.dst[e];
    j.open('{').key("id").str(hex(g.edge_id(e))).key("type").str(g.rels.names[g.rel[e]]);
    j.key("from").str(hex(g.id[a])).key("from_value").str(g.value(a)).key("to").str(hex(g.id[b])).key("to_value").str(g.value(b));
    prov_json(g, g.eprov[e], j);
    j.close('}');
}

// ---- arguments

struct In {
    const Args& a;
    std::vector<bool> used = std::vector<bool>(a.size());

    std::string_view get(std::string_view k, std::string_view otherwise = "") {
        for (size_t i = 0; i < a.size(); i++) if (a[i].first == k) { used[i] = true; return a[i].second; }
        return otherwise;
    }
    u64 num(std::string_view k, u64 otherwise, u64 most, int base = 10) {
        auto v = get(k);
        if (v.empty()) return otherwise;
        u64 n = 0;
        auto [end, err] = std::from_chars(v.data(), v.data() + v.size(), n, base);
        if (err != std::errc() || end != v.data() + v.size() || n > most) throw Bad(std::string(k) + " is not a number up to " + std::to_string(most));
        return n;
    }
    u32 limit() { return u32(std::max<u64>(1, num("limit", 100, 10000))); }
    template <size_t N>
    int one_of(std::string_view k, const char* const (&names)[N]) { // -1: not given
        auto v = get(k);
        if (v.empty()) return -1;
        for (size_t i = 0; i < N; i++) if (v == names[i]) return int(i);
        throw Bad("unknown " + std::string(k) + " \"" + std::string(v) + "\"");
    }
    // A misspelled filter must not look like an answer without matches.
    void done() const {
        for (size_t i = 0; i < a.size(); i++) if (!used[i]) throw Bad("unknown argument \"" + a[i].first + "\"");
    }
};

u32 name_of(const Dict& d, std::string_view v, const char* what) {
    if (v.empty()) return kNone;
    u32 i = d.find(v);
    if (i == kNone) throw Bad("unknown " + std::string(what) + " \"" + std::string(v) + "\"");
    return i;
}

struct TypeSet {
    std::vector<bool> has; // empty: all
    TypeSet(const Dict& d, std::string_view list) {
        if (list.empty()) return;
        has.resize(256);
        while (!list.empty()) {
            size_t n = std::min(list.find(','), list.size());
            has[name_of(d, list.substr(0, n), "type")] = true;
            list.remove_prefix(std::min(n + 1, list.size()));
        }
    }
    bool operator()(u8 t) const { return has.empty() || has[t]; }
};

u32 the_node(const Graph& g, In& in) {
    u32 n;
    if (auto v = in.get("value"); !v.empty()) {
        if (auto t = in.get("type"); !t.empty()) n = g.find(name_of(g.types, t, "type"), v);
        else {
            n = kNone;
            for (u32 t2 = 0; t2 < g.types.names.size() && n == kNone; t2++) n = g.find(t2, v);
        }
    } else {
        n = g.find(in.num("id", 0, ~0ull, 16));
    }
    if (n == kNone) throw Bad("no such node: give id, or value and perhaps type");
    return n;
}

struct Filter {
    u32 source, scan;
    u64 since, until, conf;
    int status, state, evidence;
    Filter(const Graph& g, In& in)
        : source(name_of(g.sources, in.get("source"), "source")), scan(name_of(g.scans, in.get("scan"), "scan")), since(in.num("since", 0, ~0u)),
          until(in.num("until", ~0u, ~0u)), conf(in.num("min_confidence", 0, 100)), status(in.one_of("status", kStatus)) {
        static constexpr const char* states[] = {"observed", "inferred", "hypothesis", "unverified"};
        static constexpr const char* yes[] = {"no", "yes"};
        state = in.one_of("state", states);
        evidence = in.one_of("evidence", yes);
    }
    bool operator()(const Prov& p) const { // the scan is the caller's
        return (source == kNone || p.source == source) && p.last >= since && p.first <= until && p.conf >= conf && (status < 0 || int(p.status()) == status) &&
               (state < 0 || (state == 3 ? p.state() != State::Observed : int(p.state()) == state)) && (evidence < 0 || (p.evid != 0) == (evidence == 1));
    }
};

// ---- questions

void stats(const Store& s, const Graph& g, Json& j) {
    j.open('{').key("nodes").num(g.nodes()).key("edges").num(g.edges()).key("edges_not_compacted").num(g.delta_edges()).key("log_bytes").num(s.log_size());
    j.key("text_bytes").num(g.text.size()).key("scans").num(g.scans.names.size() - 1).key("changes").num(g.changes.size());
    auto counts = [&](const char* k, const Dict& d, const std::vector<u64>& n) {
        j.key(k).open('{');
        for (size_t i = 0; i < n.size(); i++) if (n[i]) j.key(d.names[i]).num(n[i]);
        j.close('}');
    };
    counts("node_types", g.types, g.type_count);
    counts("edge_types", g.rels, g.rel_count);
    j.close('}');
}

void types(const Graph& g, Json& j) {
    j.open('{').key("node_types").open('[');
    for (size_t i = 0; i < g.types.names.size(); i++) j.open('{').key("name").str(g.types.names[i]).key("category").str(g.type_cat[i]).close('}');
    j.close(']').key("edge_types").open('[');
    for (auto& n : g.rels.names) j.str(n);
    j.close(']').close('}');
}

void change_json(const Graph& g, const Change& c, Json& j) {
    auto names = c.what ? kState : kStatus;
    j.open('{').key("time").num(c.time).key("scan").str(g.scans.names[c.scan]).key(c.edge ? "edge" : "node").str(hex(c.edge ? g.edge_id(c.row) : g.id[c.row]));
    j.key("value").str(c.edge ? std::string(g.value(g.src[c.row])) + " " + g.rels.names[g.rel[c.row]] + " " + std::string(g.value(g.dst[c.row])) : std::string(g.value(c.row)));
    j.key("what").str(c.what ? "state" : "status").key("from").str(names[c.from]).key("to").str(names[c.to]).close('}');
}

void node(const Store& s, const Graph& g, In& in, Json& j) {
    u32 n = the_node(g, in), limit = in.limit();
    in.done();
    j.open('{').key("node");
    node_json(g, n, j);
    j.key("statements").open('[');
    g.statements(g.nprov[n], [&](const Obs& o) {
        j.open('{').key("source").str(g.sources.names[o.source]).key("evidence").str(g.string(o.evid)).key("state").str(kState[o.state]);
        j.key("confidence").num(o.conf).key("time").num(o.time).close('}');
    });
    j.close(']').key("properties").open('[');
    s.rows("SELECT key, value, first, last, source, scan FROM prop WHERE node = CAST(?1 AS INTEGER) ORDER BY key, last DESC", {std::to_string(int64_t(g.id[n]))}, [&](auto& r) {
        j.open('{').key("key").str(r[0]).key("value").str(r[1]).key("first_seen").num(std::stoull(r[2])).key("last_seen").num(std::stoull(r[3]));
        j.key("source").str(r[4]).key("scan").str(r[5]).close('}');
    });
    j.close(']').key("edges").open('[');
    u32 left = limit;
    bool more = false;
    for (bool inward : {false, true})
        g.each_edge(n, inward, [&](u32 e, u32) {
            if (!left) return !(more = true);
            left--;
            edge_json(g, e, j);
            return true;
        });
    j.close(']').key("more").flag(more).key("changes").open('[');
    for (size_t i = g.changes.size(), left2 = limit; i-- && left2;) // changes are rare: a scan is fast enough
        if (const Change& c = g.changes[i]; !c.edge && c.row == n) change_json(g, c, j), left2--;
    j.close(']').close('}');
}

void neighbors(const Graph& g, In& in, Json& j) {
    static constexpr const char* dirs[] = {"out", "in", "both"};
    static constexpr const char* which[] = {"active", "any"};
    u32 start = the_node(g, in), limit = in.limit();
    u64 depth = std::max<u64>(1, in.num("depth", 1, 16));
    int dir = in.one_of("dir", dirs);
    bool any = in.one_of("status", which) == 1;
    TypeSet want(g.types, in.get("to_type")), rel(g.rels, in.get("rel"));
    in.done();
    std::unordered_set<u32> met{start}, used;
    std::deque<std::pair<u32, u32>> todo{{start, 0}};
    std::vector<u32> nodes{start}, edges;
    bool more = false;
    // to_type picks what is returned; the walk goes on through the others.
    // A node like "nginx" can have a million edges: the walk itself is bounded too.
    u64 steps = 50 * u64(limit) + 10000;
    while (!todo.empty() && !more) {
        auto [n, d] = todo.front();
        todo.pop_front();
        if (d == depth) continue;
        for (bool inward : {false, true}) {
            if ((dir == 0 && inward) || (dir == 1 && !inward)) continue;
            g.each_edge(n, inward, [&](u32 e, u32 o) {
                if (!steps--) return !(more = true);
                if (!rel(g.rel[e]) || (!any && (g.eprov[e].status() != Status::Active || g.nprov[o].status() != Status::Active))) return true;
                bool fresh = !met.contains(o);
                if (fresh && want(g.type[o])) {
                    if (nodes.size() > limit) return !(more = true);
                    nodes.push_back(o);
                }
                if (fresh) met.insert(o), todo.push_back({o, d + 1});
                if (edges.size() < 4ull * limit) { if (used.insert(e).second) edges.push_back(e); }
                else more = true;
                return true;
            });
            if (more) break;
        }
    }
    j.open('{').key("nodes").open('[');
    for (u32 n : nodes) node_json(g, n, j);
    j.close(']').key("edges").open('[');
    for (u32 e : edges) edge_json(g, e, j);
    j.close(']').key("more").flag(more).close('}');
}

void search(const Graph& g, In& in, Json& j) {
    std::string text(in.get("text"));
    u32 limit = in.limit();
    TypeSet type(g.types, in.get("type"));
    in.done();
    if (text.empty()) throw Bad("text is empty");
    std::vector<std::pair<u32, u32>> found; // rank, node
    std::unordered_set<u32> exact;
    for (u32 t = 0; t < g.types.names.size(); t++)
        if (u32 n = type(u8(t)) ? g.find(t, text) : kNone; n != kNone) exact.insert(n), found.push_back({0, n});
    u64 as_id = 0;
    if (text.size() == 16 && std::from_chars(text.data(), text.data() + 16, as_id, 16).ptr == text.data() + 16)
        if (u32 n = g.find(as_id); n != kNone && type(g.type[n]) && exact.insert(n).second) found.push_back({0, n});
    std::transform(text.begin(), text.end(), text.begin(), lower);
    u32 most = std::max(4096u, limit); // enough to rank; "com" can match all
    bool more = false;
    g.search(text, [&](u32 n) {
        if (!type(g.type[n]) || exact.contains(n)) return true;
        if (found.size() >= most) return !(more = true);
        auto v = g.value(n);
        bool starts = std::equal(text.begin(), text.end(), v.begin(), [](char a, char b) { return a == lower(b); });
        found.push_back({(starts ? 1u : 100000u) + u32(v.size()), n});
        return true;
    });
    size_t k = std::min<size_t>(limit, found.size());
    std::partial_sort(found.begin(), found.begin() + long(k), found.end());
    j.open('{').key("nodes").open('[');
    for (size_t i = 0; i < k; i++) node_json(g, found[i].second, j);
    j.close(']').key("more").flag(more || k < found.size()).close('}');
}

// list answers "nodes" and "edges": all rows that pass the filters. next is where to go on.
void list(const Graph& g, In& in, Json& j, bool edges) {
    TypeSet type(edges ? g.rels : g.types, in.get("type"));
    Filter f(g, in);
    u32 limit = in.limit(), after = u32(in.num("after", 0, ~0u));
    in.done();
    u32 next = 0, left = limit;
    j.open('{').key(edges ? "edges" : "nodes").open('[');
    auto row = [&](u32 r) {
        if (!type(edges ? g.rel[r] : g.type[r]) || !f(edges ? g.eprov[r] : g.nprov[r])) return true;
        if (!left--) { next = r; return false; }
        edges ? edge_json(g, r, j) : node_json(g, r, j);
        return true;
    };
    if (f.scan != kNone) {
        auto rows = g.seen_in(f.scan, edges);
        for (auto it = std::lower_bound(rows.begin(), rows.end(), after); it != rows.end() && row(*it); ++it) {}
    } else {
        for (u32 r = after, end = edges ? g.edges() : g.nodes(); r < end && row(r); r++) {}
    }
    j.close(']').key("next").num(next).close('}');
}

void diff(const Graph& g, In& in, Json& j) {
    u32 a = name_of(g.scans, in.get("from"), "scan"), b = name_of(g.scans, in.get("to"), "scan"), limit = in.limit();
    in.done();
    if (a == kNone || b == kNone) throw Bad("give two scans: from and to");
    j.open('{');
    for (bool edges : {false, true}) {
        auto x = g.seen_in(a, edges), y = g.seen_in(b, edges);
        // Not seen again is not gone: the later scan may have looked elsewhere. Removal has a status of its own.
        for (bool fresh : {true, false}) {
            std::vector<u32> d;
            auto &p = fresh ? y : x, &q = fresh ? x : y;
            std::set_difference(p.begin(), p.end(), q.begin(), q.end(), std::back_inserter(d));
            std::string k = std::string(fresh ? "new_" : "not_seen_again_") + (edges ? "edges" : "nodes");
            j.key(k + "_total").num(d.size()).key(k).open('[');
            for (size_t i = 0; i < d.size() && i < limit; i++) edges ? edge_json(g, d[i], j) : node_json(g, d[i], j);
            j.close(']');
        }
    }
    j.key("changes").open('[');
    for (size_t i = g.changes.size(); i-- && limit;) if (g.changes[i].scan == b) change_json(g, g.changes[i], j), limit--;
    j.close(']').close('}');
}

// shared: what else uses the addresses, networks and certificates of a node.
void shared(const Graph& g, In& in, Json& j) {
    u32 n = the_node(g, in), limit = in.limit();
    TypeSet via(g.types, in.get("via", "ip,asn,network_range,certificate,tenant"));
    in.done();
    auto active = [&](u32 e, u32 o) { return g.eprov[e].status() == Status::Active && g.nprov[o].status() == Status::Active; };
    std::unordered_set<u32> met;
    j.open('{').key("shared").open('[');
    for (bool inward : {false, true})
        g.each_edge(n, inward, [&](u32 e, u32 v) {
            if (!via(g.type[v]) || !active(e, v) || !met.insert(v).second) return true;
            std::vector<std::pair<u32, u32>> others;
            bool more = false;
            u64 steps = 10000 + limit; // of a hub
            for (bool back : {false, true})
                g.each_edge(v, back, [&](u32 e2, u32 o) {
                    if (o == n || g.type[o] == g.type[v] || !active(e2, o)) return --steps > 0;
                    if (others.size() == limit || !--steps) return !(more = true);
                    others.push_back({e2, o});
                    return true;
                });
            if (others.empty()) return met.size() < limit;
            j.open('{').key("via");
            node_json(g, v, j);
            j.key("link_state").str(kState[u8(g.eprov[e].state())]).key("nodes").open('[');
            for (auto [e2, o] : others)
                j.open('{').key("id").str(hex(g.id[o])).key("type").str(g.types.names[g.type[o]]).key("value").str(g.value(o)).key("link_state").str(kState[u8(g.eprov[e2].state())]).close('}');
            j.close(']').key("more").flag(more).close('}');
            return met.size() < limit;
        });
    j.close(']').close('}');
}

// risky_tech: technologies of the assets that a vulnerability or finding affects, with how many of those are observed facts.
void risky_tech(const Graph& g, In& in, Json& j) {
    u32 limit = in.limit(), affected = g.rels.find("AFFECTED_BY"), uses = g.rels.find("USES"), runs = g.rels.find("RUNS");
    in.done();
    struct Count { u64 assets = 0, observed = 0; };
    std::unordered_map<u32, Count> tech;
    std::unordered_map<u32, bool> assets; // observed
    for (u32 e = 0; e < g.edges(); e++)
        if (g.rel[e] == affected && g.eprov[e].status() == Status::Active) assets[g.src[e]] |= g.eprov[e].state() == State::Observed;
    for (auto [a, sure] : assets) {
        auto put = [&, sure = sure](u32 t, bool also) { tech[t].assets++; tech[t].observed += sure && also; };
        if (g.type_cat[g.type[a]] == "technology") put(a, true);
        g.each_edge(a, false, [&, a = a](u32 e, u32 o) {
            if ((g.rel[e] == uses || g.rel[e] == runs) && o != a && g.type_cat[g.type[o]] == "technology" && g.eprov[e].status() == Status::Active)
                put(o, g.eprov[e].state() == State::Observed);
            return true;
        });
    }
    std::vector<std::pair<u32, Count>> all(tech.begin(), tech.end());
    std::sort(all.begin(), all.end(), [](auto& x, auto& y) { return x.second.assets != y.second.assets ? x.second.assets > y.second.assets : x.first < y.first; });
    j.open('{').key("technologies").open('[');
    for (size_t i = 0; i < all.size() && i < limit; i++) {
        j.open('{').key("node");
        node_json(g, all[i].first, j);
        j.key("affected_assets").num(all[i].second.assets).key("of_them_observed").num(all[i].second.observed).close('}');
    }
    j.close(']').close('}');
}

} // namespace

std::string query(const Store& s, std::string_view op, const Args& args) {
    In in{args};
    Json j;
    if (op == "scans") {
        in.done();
        j.open('{').key("scans").open('[');
        s.rows("SELECT name, target, started, ended, status FROM scan ORDER BY started DESC LIMIT 1000", {}, [&](auto& r) {
            j.open('{').key("name").str(r[0]).key("target").str(r[1]).key("started").num(std::stoull(r[2]));
            if (!r[3].empty()) j.key("ended").num(std::stoull(r[3]));
            j.key("status").str(r[4] == "0" ? "running" : r[4] == "1" ? "done" : "failed").close('}');
        });
        return j.close(']').close('}').s;
    }
    if (op == "evidence") {
        std::string id(in.get("id"));
        in.done();
        bool any = false;
        s.rows("SELECT id, kind, place, time, source, scan FROM evidence WHERE id = ?1", {id}, [&](auto& r) {
            any = true;
            j.open('{').key("id").str(r[0]).key("kind").str(r[1]).key("place").str(r[2]).key("time").num(std::stoull(r[3])).key("source").str(r[4]).key("scan").str(r[5]).close('}');
        });
        if (!any) throw Bad("no such evidence");
        return j.s;
    }
    return s.read([&](const Graph& g) {
        if (op == "stats") in.done(), stats(s, g, j);
        else if (op == "types") in.done(), types(g, j);
        else if (op == "node") node(s, g, in, j);
        else if (op == "neighbors") neighbors(g, in, j);
        else if (op == "search") search(g, in, j);
        else if (op == "nodes" || op == "edges") list(g, in, j, op == "edges");
        else if (op == "diff") diff(g, in, j);
        else if (op == "shared") shared(g, in, j);
        else if (op == "risky_tech") risky_tech(g, in, j);
        else throw Bad("unknown question \"" + std::string(op) + "\"");
        return std::move(j.s);
    });
}
