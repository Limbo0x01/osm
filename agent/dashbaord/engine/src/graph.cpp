#include "graph.hpp"

#include <algorithm>
#include <tuple>

namespace {

struct Builtin { const char *cat, *names; };
constexpr Builtin kNodeTypes[] = {
    {"infrastructure", "organization domain subdomain ip asn network_range dns_record tenant"},
    {"network", "port service protocol host"},
    {"web", "website url api_endpoint parameter http_route javascript_file"},
    {"technology", "technology framework library web_server operating_system software_version"},
    {"intelligence", "repository certificate cloud_resource storage_bucket email_domain exposed_document"},
    {"security", "vulnerability misconfiguration security_finding attack_path"},
    {"operations", "scan recon_task tool evidence discovery_event"},
};
constexpr u32 kFetch = 32;
constexpr const char* kEdgeTypes =
    "RESOLVES_TO BELONGS_TO HOSTS RUNS USES CONTAINS DISCOVERED_BY HAS_PARAMETER AFFECTED_BY SUPPORTED_BY OBSERVED_IN "
    "CONNECTS_TO DERIVED_FROM RELATED_TO";

template <class F>
void words(std::string_view s, F&& f) {
    while (!s.empty()) {
        size_t n = std::min(s.find(' '), s.size());
        f(s.substr(0, n));
        s.remove_prefix(std::min(n + 1, s.size()));
    }
}

bool type_name(std::string_view s) {
    return !s.empty() && s.size() <= 40 && std::all_of(s.begin(), s.end(), [](char c) { return c == '_' || (c >= '0' && c <= '9') || (lower(c) >= 'a' && lower(c) <= 'z'); });
}

// The bits of the search index for the letter pairs and triples of s.
template <class F>
void grams(std::string_view s, F&& f) {
    u32 g = 0;
    for (size_t i = 0; i < s.size(); i++) {
        g = (g << 8 | u8(lower(s[i]))) & 0xffffff;
        if (i >= 1) f((g & 0xffff) * 0x9e3779b1u >> 20);
        if (i >= 2) f((g ^ 0x5bd1e995u) * 0x85ebca6bu >> 20);
    }
}

bool contains(std::string_view s, std::string_view lower_text) {
    if (s.size() < lower_text.size()) return false;
    char a = lower_text[0], A = a >= 'a' && a <= 'z' ? char(a - 32) : a;
    for (size_t i = 0, last = s.size() - lower_text.size(); i <= last; i++) {
        if (s[i] != a && s[i] != A) continue;
        size_t k = 1;
        while (k < lower_text.size() && lower(s[i + k]) == lower_text[k]) k++;
        if (k == lower_text.size()) return true;
    }
    return false;
}

} // namespace

Graph::Graph(u64 id_mask) : mask_(id_mask) {
    for (auto& b : kNodeTypes)
        words(b.names, [&](std::string_view n) { add_type(types, type_cat, type_seed_, type_count, n, b.cat); });
    words(kEdgeTypes, [&](std::string_view n) { add_type(rels, rel_cat, rel_seed_, rel_count, n, ""); });
    sources.put("");
    scans.put("");
    scan_rows.push_back({});
    text.resize(4); // ref 0: the empty string
}

// The seed comes from the name, so an ID is the same in every graph, whatever types that graph learned before.
u32 Graph::add_type(Dict& d, std::vector<std::string>& cats, std::vector<u64>& seeds, std::vector<u64>& counts, std::string_view name, std::string_view cat) {
    u32 i = d.put(name);
    if (i == cats.size()) {
        cats.emplace_back(cat);
        seeds.push_back(hash64(name, 0));
        counts.push_back(0);
    }
    return i;
}

u32 Graph::put_string(std::string_view s) {
    size_t at = text.size(), n = (2 + s.size() + 3) / 4 * 4;
    text.resize(at + n);
    u16 len = u16(s.size());
    std::memcpy(&text[at], &len, 2);
    std::memcpy(&text[at + 2], s.data(), s.size());
    return u32(at / 4);
}

// lookup finds a node, or the ID that it would get. An ID that another value already has is passed on to the next.
u32 Graph::lookup(u32 t, std::string_view v, u64& i) const {
    i = hash64(v, type_seed_[t]) & mask_;
    for (;; i = (i + 0x9e3779b97f4a7c15ull) & mask_) { // odd, so it comes by every ID
        if (!i) continue; // 0 is no ID
        u32 n = find(i);
        if (n == kNone || (type[n] == t && value(n) == v)) return n;
    }
}

std::string Graph::check(const Frame& f) const {
    if (f.head.records > kMaxRecords) return "too many records in one frame";
    std::vector<std::string_view> new_types, new_rels; // that the frame itself brings
    auto known = [&](const Dict& d, const std::vector<std::string_view>& fresh, std::string_view s) {
        return d.find(s) != kNone || std::find(fresh.begin(), fresh.end(), s) != fresh.end();
    };
    // The type of every record is one of a few strings: look each up once.
    std::vector<u8> ok_type(f.str.size()), ok_rel(f.str.size());
    u64 bytes = 0;
    for (auto s : f.str) bytes += s.size() + 6;
    if (id.size() + 2ull * f.head.records > kMaxNodes || src.size() + u64(f.head.records) > kMaxEdges || text.size() + bytes > text.max() ||
        obs.size() + 3ull * f.head.records > obs.max() || changes.size() + 6ull * f.head.records > changes.max() || seen.size() + 6ull * f.head.records > seen.max())
        return "the graph is full";
    std::vector<u8> ok_source(f.str.size());
    size_t new_sources = 0;
    for (u32 i = 0; i < f.head.records; i++) {
        const Rec& r = f.rec[i];
        auto bad = [&](const std::string& why) { return "record " + std::to_string(i) + ": " + why; };
        for (u32 s : {r.a_type, r.a, r.b_type, r.b, r.rel, r.source, r.scan, r.evid})
            if (s >= f.str.size()) return bad("points at a string that is not there");
        if (r.status > 2 || u8(r.state) > 2 || r.conf > 100) return bad("status, state or confidence is out of range");
        if (!r.time) return bad("has no time");
        if (!ok_source[r.source]) {
            ok_source[r.source] = 1;
            new_sources += sources.find(f.str[r.source]) == kNone;
            if (sources.names.size() + new_sources > 65535) return bad("too many different sources: a source is the name of a tool");
        }
        if (f.str[r.a].empty()) return bad("names nothing");
        auto node_type = [&](u32 t) { return ok_type[t] || (ok_type[t] = known(types, new_types, f.str[t])); };
        switch (r.op) {
        case Op::Node:
            if (!node_type(r.a_type)) return bad("unknown node type \"" + std::string(f.str[r.a_type]) + "\"");
            break;
        case Op::Edge:
            if (!node_type(r.a_type) || !node_type(r.b_type)) return bad("unknown node type");
            if (!ok_rel[r.rel] && !(ok_rel[r.rel] = known(rels, new_rels, f.str[r.rel])))
                return bad("unknown relationship \"" + std::string(f.str[r.rel]) + "\"");
            if (f.str[r.b].empty()) return bad("names no target");
            if (r.a == r.b && r.a_type == r.b_type) return bad("links a node to itself");
            break;
        case Op::Prop:
            if (!node_type(r.a_type)) return bad("unknown node type");
            if (f.str[r.b].empty()) return bad("has no key");
            break;
        case Op::Scan: case Op::Evidence:
            break;
        case Op::NodeType: case Op::EdgeType: {
            if (!type_name(f.str[r.a])) return bad("a type's name is 1 to 40 letters, digits or _");
            bool n = r.op == Op::NodeType;
            auto& fresh = n ? new_types : new_rels;
            if (!known(n ? types : rels, fresh, f.str[r.a])) fresh.push_back(f.str[r.a]);
            if ((n ? types : rels).names.size() + fresh.size() > 255) return bad("too many types");
            break;
        }
        default:
            return bad("unknown operation");
        }
    }
    return "";
}

void Graph::saw(u32 scan, u32 row, bool edge) {
    u32& head = edge ? scan_rows[scan].edges : scan_rows[scan].nodes;
    if (!head || seen[head - 1].n == Seen::kRows) {
        seen.resize(seen.size() + 1);
        seen[seen.size() - 1].next = head;
        head = u32(seen.size());
    }
    Seen& c = seen[head - 1];
    c.row[c.n++] = row;
}

// observe takes one more statement in. The order of statements must not matter for first, last and the strongest state.
void Graph::observe(Prov& p, const Prov& now, bool fresh, u32 row, bool edge) {
    if (fresh) {
        p = now;
        saw(now.scan, row, edge);
        return;
    }
    bool newer = now.first >= p.last;
    p.first = std::min(p.first, now.first);
    p.last = std::max(p.last, now.first);
    if (p.scan != now.scan) {
        saw(now.scan, row, edge);
        if (newer) p.scan = now.scan;
    }
    Status st = p.status(), st2 = now.status();
    State s = p.state(), s2 = now.state();
    // What was refuted comes back only when it is observed, not when somebody supposes it again.
    if (newer && st2 != st && !(st == Status::Refuted && st2 == Status::Active && s2 != State::Observed)) {
        changes.push({now.first, now.scan, row, edge, 0, u8(st), u8(st2)});
        st = st2;
    }
    // The same source with the same evidence says nothing new.
    // shortcut: looks at the 64 newest statements only, so a repeat of an older one is kept twice; statements() drops it.
    bool said = p.evid == now.evid && p.source == now.source && s == s2;
    u32 at = p.more;
    for (int i = 0; at && !said && i < 64; i++, at = obs[at - 1].next) {
        const Obs& o = obs[at - 1];
        said = o.evid == now.evid && o.source == now.source && State(o.state) == s2;
    }
    if (s2 < s) { // a stronger statement takes the row; the old one stays on record
        changes.push({now.first, now.scan, row, edge, 1, u8(s), u8(s2)});
        obs.push({p.evid, p.first, p.more, p.source, p.conf, u8(s)});
        p.more = u32(obs.size());
        p.evid = now.evid, p.source = now.source, p.conf = now.conf, s = s2;
    } else {
        if (s2 == s) p.conf = std::max(p.conf, now.conf);
        if (!said) {
            obs.push({now.evid, now.first, p.more, now.source, now.conf, u8(s2)});
            p.more = u32(obs.size());
        }
    }
    p.set(st, s);
}

u32 Graph::evidence(const Frame& f, u32 s) {
    if (!s) return 0;
    u32& ref = memo_[s].evid;
    if (ref != kNone) return ref;
    u64 h = hash64(f.str[s], 1);
    ref = by_evid.find(h, [&](u32 r) { return string(r) == f.str[s]; });
    if (ref == kNone) {
        ref = put_string(f.str[s]);
        by_evid.insert(h, ref, [&](u32 r) { return hash64(string(r), 1); });
    }
    return ref;
}

Prov Graph::prov(const Frame& f, const Rec& r, Status st) {
    u32 &src = memo_[r.source].source, &scan = memo_[r.scan].scan;
    if (src == kNone) src = sources.put(f.str[r.source]);
    if (scan == kNone && (scan = scans.put(f.str[r.scan])) == scan_rows.size()) scan_rows.push_back({});
    Prov p{r.time, r.time, scan, evidence(f, r.evid), 0, u16(src), r.conf, 0};
    p.set(st, r.state);
    return p;
}

// fetch brings into the cache what the next records will need. In a large graph each lookup is a chain of misses; done
// for many records at once they overlap. It changes nothing, and a wrong guess costs only time.
void Graph::fetch(const Frame& f, u32 from, u32 to) {
    struct { u64 hash; u32 str, type, row; } todo[2 * kFetch];
    u32 n = 0;
    auto want = [&](u32 ts, u32 s) {
        u32 t = type_of(f, ts);
        if (t == kNone || (memo_[s].node_type == t && memo_[s].node != kNone)) return;
        u64 h = hash64(f.str[s], type_seed_[t]) & mask_;
        by_id.prefetch(h);
        todo[n++] = {h, s, t, kNone};
    };
    for (u32 i = from; i < to; i++) {
        const Rec& r = f.rec[i];
        if (r.op <= Op::Prop) want(r.a_type, r.a);
        if (r.op == Op::Edge) want(r.b_type, r.b);
    }
    for (u32 i = 0; i < n; i++)
        if (u32 x = todo[i].row = by_id.guess(todo[i].hash); x != kNone) {
            __builtin_prefetch(&id[x]); __builtin_prefetch(&val[x]); __builtin_prefetch(&type[x]);
            __builtin_prefetch(&nprov[x], 1); __builtin_prefetch(&head_out[x], 1); __builtin_prefetch(&head_in[x], 1);
        }
    for (u32 i = 0; i < n; i++) if (todo[i].row != kNone) __builtin_prefetch(&text[size_t(val[todo[i].row]) * 4]);
    for (u32 i = 0; i < n; i++)
        if (u32 x = todo[i].row; x != kNone && type[x] == todo[i].type && value(x) == f.str[todo[i].str]) {
            memo_[todo[i].str].node_type = todo[i].type, memo_[todo[i].str].node = x;
            if (nprov[x].more) __builtin_prefetch(&obs[nprov[x].more - 1]);
        }
    u64 eid[kFetch];
    n = 0;
    for (u32 i = from; i < to; i++) {
        const Rec& r = f.rec[i];
        const Memo &a = memo_[r.a], &b = memo_[r.b];
        if (r.op != Op::Edge || a.node == kNone || b.node == kNone) continue;
        u32 t = rel_of(f, r.rel);
        if (t != kNone) by_edge.prefetch(eid[n++] = edge_id(a.node, t, b.node));
    }
    for (u32 i = 0; i < n; i++) if (u32 e = by_edge.guess(eid[i]); e != kNone) { __builtin_prefetch(&src[e]); __builtin_prefetch(&dst[e]); __builtin_prefetch(&eprov[e], 1); }
}

// node finds or adds the node that a record names. own: the record is about it, not about an edge that ends there.
u32 Graph::node(const Frame& f, u32 ts, u32 s, const Rec& r, bool own) {
    u32 t = type_of(f, ts);
    u32 n = memo_[s].node_type == t ? memo_[s].node : kNone;
    bool fresh = false;
    if (n == kNone) {
        u64 i;
        n = lookup(t, f.str[s], i);
        if ((fresh = n == kNone)) {
            n = nodes();
            id.push(i);
            val.push(put_string(f.str[s]));
            type.push(u8(t));
            nprov.resize(n + 1);
            head_out.resize(n + 1);
            head_in.resize(n + 1);
            type_count[t]++;
            by_id.insert(i, n, [&](u32 x) { return id[x]; });
            if (n % kSigNodes == 0) sig.resize((n / kSigNodes + 1) * kSigWords);
            u64* w = &sig[size_t(n / kSigNodes) * kSigWords];
            grams(f.str[s], [&](u32 b) { w[b / 64] |= 1ull << b % 64; });
        }
        memo_[s].node_type = t, memo_[s].node = n;
    }
    // Who supposes or refutes an edge has said nothing about nodes that are known.
    if (!own && !fresh && (r.state != State::Observed || r.status)) return n;
    Prov& p = nprov[n];
    if (!own && p.own()) { // an edge shows that its ends exist, not what was said about them: it can't confirm a guess or bring back what was refuted
        const Prov now = prov(f, r, Status::Active);
        if (p.scan != now.scan) {
            saw(now.scan, n, false);
            if (now.first >= p.last) p.scan = now.scan;
        }
        p.first = std::min(p.first, now.first), p.last = std::max(p.last, now.first);
        return n;
    }
    observe(p, prov(f, r, own ? Status(r.status) : Status::Active), fresh, n, false);
    if (own) p.bits |= 16;
    return n;
}

void Graph::edge(const Frame& f, const Rec& r) {
    u32 a = node(f, r.a_type, r.a, r, false), b = node(f, r.b_type, r.b, r, false), t = rel_of(f, r.rel);
    u32 e = find_edge(a, t, b);
    bool fresh = e == kNone;
    if (fresh) {
        e = edges();
        src.push(a);
        dst.push(b);
        rel.push(u8(t));
        eprov.resize(e + 1);
        next_out.push(head_out[a]);
        next_in.push(head_in[b]);
        head_out[a] = head_in[b] = e + 1;
        rel_count[t]++;
        by_edge.insert(edge_id(e), e, [&](u32 x) { return edge_id(x); });
    }
    observe(eprov[e], prov(f, r, Status(r.status)), fresh, e, true);
}

void Graph::apply(const Frame& f) {
    memo_.assign(f.str.size(), {kNone, kNone, kNone, kNone, kNone, kNone, kNone});
    for (u32 i = 0; i < f.head.records; i++) {
        if (i % kFetch == 0) fetch(f, i, std::min(i + kFetch, f.head.records));
        const Rec& r = f.rec[i];
        switch (r.op) {
        case Op::Node: case Op::Prop: node(f, r.a_type, r.a, r, true); break;
        case Op::Edge: edge(f, r); break;
        case Op::Scan: if (scans.put(f.str[r.a]) == scan_rows.size()) scan_rows.push_back({}); break;
        case Op::Evidence: evidence(f, r.a); break;
        case Op::NodeType: add_type(types, type_cat, type_seed_, type_count, f.str[r.a], f.str[r.b]); break;
        case Op::EdgeType: add_type(rels, rel_cat, rel_seed_, rel_count, f.str[r.a], f.str[r.b]); break;
        }
    }
    u64& last = producers[f.head.producer];
    last = std::max(last, f.head.seq);
}

Graph::Csr Graph::compact(const Graph& g, u32 nodes, u32 edges) {
    Csr c;
    c.nodes = nodes, c.edges = edges;
    auto side = [&](const Column<u32>& key, Column<u32>& at, Column<u32>& rows) {
        at = Column<u32>(size_t(nodes) + 2);
        rows = Column<u32>(edges);
        at.resize(size_t(nodes) + 2);
        rows.resize(edges);
        for (u32 e = 0; e < edges; e++) at[size_t(key[e]) + 2]++;
        for (size_t n = 2; n < size_t(nodes) + 2; n++) at[n] += at[n - 1];
        // at[n + 1] is where node n starts; filling moves it to where n ends, which is where n + 1 starts.
        for (u32 e = 0; e < edges; e++) {
            if (e + 16 < edges) __builtin_prefetch(&at[size_t(key[e + 16]) + 1], 1);
            rows[at[size_t(key[e]) + 1]++] = e;
        }
    };
    side(g.src, c.out_at, c.out);
    side(g.dst, c.in_at, c.in);
    return c;
}

void Graph::adopt(Csr&& c) {
    std::swap(base, c); // the old one goes with the caller's c
    next_out.forget(base.edges);
    next_in.forget(base.edges);
}

std::vector<u32> Graph::seen_in(u32 scan, bool edges) const {
    std::vector<u32> out;
    for (u32 c = edges ? scan_rows[scan].edges : scan_rows[scan].nodes; c; c = seen[c - 1].next)
        out.insert(out.end(), seen[c - 1].row, seen[c - 1].row + seen[c - 1].n);
    std::sort(out.begin(), out.end()); // two scans at a time can note a row twice
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

void Graph::search(std::string_view want, const std::function<bool(u32)>& f) const {
    if (want.empty()) return;
    u64 bits[kSigWords] = {};
    grams(want, [&](u32 b) { bits[b / 64] |= 1ull << b % 64; });
    std::vector<std::pair<u32, u64>> need;
    for (u32 i = 0; i < kSigWords; i++) if (bits[i]) need.push_back({i, bits[i]});
    for (u32 n = 0; n < nodes(); n += kSigNodes) {
        const u64* w = &sig[size_t(n / kSigNodes) * kSigWords];
        if (!std::all_of(need.begin(), need.end(), [&](auto& x) { return (w[x.first] & x.second) == x.second; })) continue;
        for (u32 i = n, end = std::min(n + kSigNodes, nodes()); i < end; i++)
            if (contains(value(i), want) && !f(i)) return;
    }
}

void Graph::statements(const Prov& p, const std::function<void(const Obs&)>& f) const {
    std::vector<Obs> said{{p.evid, p.first, 0, p.source, p.conf, u8(p.state())}};
    f(said[0]);
    for (u32 at = p.more; at; at = obs[at - 1].next) {
        const Obs& o = obs[at - 1];
        if (std::any_of(said.begin(), said.end(), [&](const Obs& x) { return x.evid == o.evid && x.source == o.source && x.state == o.state; })) continue;
        said.push_back(o);
        f(o);
    }
}

// ---- what a snapshot keeps besides the columns

namespace {
struct Out {
    std::string s;
    template <class T> void num(T v) { s.append(reinterpret_cast<const char*>(&v), sizeof v); }
    void str(std::string_view v) { num(u32(v.size())); s += v; }
    void strs(const std::vector<std::string>& v) { num(u32(v.size())); for (auto& x : v) str(x); }
};
struct In {
    std::string_view s;
    template <class T> T num() {
        T v;
        if (s.size() < sizeof v) throw std::runtime_error("the snapshot is damaged");
        std::memcpy(&v, s.data(), sizeof v);
        s.remove_prefix(sizeof v);
        return v;
    }
    std::string str() {
        u32 n = num<u32>();
        if (s.size() < n) throw std::runtime_error("the snapshot is damaged");
        std::string v(s.substr(0, n));
        s.remove_prefix(n);
        return v;
    }
    std::vector<std::string> strs() { std::vector<std::string> v(num<u32>()); for (auto& x : v) x = str(); return v; }
};
} // namespace

std::string Graph::save_meta() const {
    Out o;
    o.num(base.nodes); o.num(base.edges);
    for (const HashIndex* x : {&by_id, &by_edge, &by_evid}) { o.num(x->cur.used); o.num(x->moved); }
    o.strs(types.names); o.strs(type_cat); o.strs(rels.names); o.strs(rel_cat); o.strs(sources.names); o.strs(scans.names);
    for (auto n : type_count) o.num(n);
    for (auto n : rel_count) o.num(n);
    for (auto r : scan_rows) o.num(r);
    o.num(u64(producers.size()));
    for (auto& [p, s] : producers) { o.num(p); o.num(s); }
    return o.s;
}

// load_meta comes before the columns: it also makes room for those whose size isn't fixed.
void Graph::load_meta(std::string_view s) {
    In in{s};
    base.nodes = in.num<u32>(); base.edges = in.num<u32>();
    for (HashIndex* x : {&by_id, &by_edge, &by_evid}) { x->cur.used = in.num<u64>(); x->moved = in.num<u64>(); }
    for (auto [d, cats, seeds, counts] : {std::tuple{&types, &type_cat, &type_seed_, &type_count}, std::tuple{&rels, &rel_cat, &rel_seed_, &rel_count}}) {
        auto names = in.strs(), cs = in.strs();
        if (names.size() != cs.size()) throw std::runtime_error("the snapshot is damaged");
        *d = {}; cats->clear(); seeds->clear(); counts->clear();
        for (size_t i = 0; i < names.size(); i++) add_type(*d, *cats, *seeds, *counts, names[i], cs[i]);
    }
    for (auto d : {&sources, &scans}) { *d = {}; for (auto& n : in.strs()) d->put(n); }
    for (auto& n : type_count) n = in.num<u64>();
    for (auto& n : rel_count) n = in.num<u64>();
    scan_rows.resize(scans.names.size());
    for (auto& r : scan_rows) r = in.num<ScanRow>();
    for (u64 n = in.num<u64>(); n; n--) { u64 p = in.num<u64>(); producers[p] = in.num<u64>(); }
}

void Graph::loaded() {
    head_out.resize(id.size()); head_in.resize(id.size());
    next_out.resize(src.size()); next_in.resize(src.size());
    if (base.edges != src.size() || base.nodes != id.size() || val.size() != id.size() || type.size() != id.size() || nprov.size() != id.size() ||
        dst.size() != src.size() || rel.size() != src.size() || eprov.size() != src.size() || base.out.size() != src.size() || base.in.size() != src.size())
        throw std::runtime_error("the snapshot is damaged");
}
