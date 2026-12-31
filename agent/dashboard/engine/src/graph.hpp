// Graph is the graph in memory. It knows nothing of files or threads: Store (store.hpp) adds both.
//
// Nodes and edges are rows of columns. What traversal needs (types, ends) lies apart from what only an inspector or a
// filter needs (Prov). Edges [0, base_edges) are in a compressed sparse row index; later ones hang in linked lists,
// newest first, until the next compaction takes them in.
#pragma once
#include <functional>
#include <vector>

#include "frame.hpp"
#include "index.hpp"

// Where a node or an edge comes from. The strongest statement is here, the others hang on more.
struct Prov {
    u32 first, last;  // unix seconds
    u32 scan;         // the latest
    u32 evid;         // string ref, 0 = none
    u32 more;         // 1 + index in Graph::obs
    u16 source;
    u8 conf;
    u8 bits;
    Status status() const { return Status(bits & 3); }
    State state() const { return State(bits >> 2 & 3); }
    bool own() const { return bits & 16; } // of a node: somebody spoke of it, not only of its edges
    void set(Status st, State s) { bits = u8((bits & 16) | u8(st) | u8(s) << 2); }
};
static_assert(sizeof(Prov) == 24);

struct Obs { // one more statement about the same thing
    u32 evid, time, next;
    u16 source;
    u8 conf, state;
};
struct Change { // of something that was known
    u32 time, scan, row;
    u8 edge;  // row is an edge
    u8 what;  // 0 status, 1 state
    u8 from, to;
};
struct Seen { // rows that a scan saw, in chunks
    static constexpr u32 kRows = 254;
    u32 next, n, row[kRows];
};
struct ScanRow { u32 nodes, edges; }; // 1 + index of the newest chunk in Graph::seen

// Dict numbers a small set of names.
struct Dict {
    std::vector<std::string> names;
    std::unordered_map<std::string, u32> ids;
    u32 find(std::string_view s) const { auto it = ids.find(std::string(s)); return it == ids.end() ? kNone : it->second; }
    u32 put(std::string_view s) {
        auto [it, fresh] = ids.try_emplace(std::string(s), u32(names.size()));
        if (fresh) names.emplace_back(s);
        return it->second;
    }
};

constexpr u32 kSigNodes = 128, kSigWords = 64; // the search index: per 128 nodes, 4096 bits for the letter pairs and triples they hold

class Graph {
public:
    // id_mask cuts the hashes short, for the test of colliding IDs.
    explicit Graph(u64 id_mask = ~0ull);

    // ---- columns, all of them in the snapshot unless it says otherwise
    Column<u64> id{kMaxNodes};
    Column<u32> val{kMaxNodes};         // string ref
    Column<u8> type{kMaxNodes};
    Column<Prov> nprov{kMaxNodes};
    Column<u32> head_out{kMaxNodes}, head_in{kMaxNodes}; // 1 + the newest edge. Not saved: a snapshot is compacted
    Column<u32> src{kMaxEdges}, dst{kMaxEdges};
    Column<u8> rel{kMaxEdges};
    Column<Prov> eprov{kMaxEdges};
    Column<u32> next_out{kMaxEdges}, next_in{kMaxEdges}; // not saved
    Column<char> text{size_t(16) << 30}; // strings: u16 length, bytes; a ref is the offset / 4
    Column<Obs> obs{size_t(1) << 30};
    Column<Change> changes{size_t(1) << 28};
    Column<Seen> seen{size_t(1) << 24};
    Column<u64> sig{kMaxNodes / kSigNodes * kSigWords};
    HashIndex by_id, by_edge, by_evid;

    struct Csr {
        u32 nodes = 0, edges = 0;
        Column<u32> out_at, out, in_at, in; // rows of node n: out[out_at[n] .. out_at[n + 1])
    } base;

    Dict types, rels, sources, scans;
    std::vector<std::string> type_cat, rel_cat;
    std::vector<ScanRow> scan_rows;
    std::vector<u64> type_count, rel_count;
    std::unordered_map<u64, u64> producers; // the last seq of each

    // ---- writing
    std::string check(const Frame& f) const; // what is wrong with it, or "". A checked frame can be applied
    void apply(const Frame& f);
    // compact builds the CSR of the edges that are there now. It may run beside readers and one writer: it reads only
    // the ends of edges [0, edges), and those never change.
    static Csr compact(const Graph& g, u32 nodes, u32 edges);
    void adopt(Csr&& c); // needs the writer's lock, returns at once
    u32 delta_edges() const { return u32(src.size()) - base.edges; }

    // ---- reading
    u32 nodes() const { return u32(id.size()); }
    u32 edges() const { return u32(src.size()); }
    std::string_view string(u32 ref) const {
        u16 n;
        std::memcpy(&n, &text[size_t(ref) * 4], 2);
        return {&text[size_t(ref) * 4 + 2], n};
    }
    std::string_view value(u32 n) const { return string(val[n]); }
    u32 find(u64 node_id) const { return by_id.find(node_id, [&](u32 r) { return id[r] == node_id; }); }
    u32 find(u32 t, std::string_view v) const { u64 i; return lookup(t, v, i); }
    u32 find_edge(u32 s, u32 r, u32 d) const {
        return by_edge.find(edge_id(s, r, d), [&](u32 e) { return src[e] == s && dst[e] == d && rel[e] == r; });
    }
    u32 find_edge(u64 eid) const { return by_edge.find(eid, [&](u32 e) { return edge_id(e) == eid; }); }
    u64 edge_id(u32 e) const { return edge_id(src[e], rel[e], dst[e]); }

    // each_edge calls f(edge, other end) for the edges that leave n (or reach it), until f returns false.
    template <class F>
    bool each_edge(u32 n, bool in, F&& f) const {
        const auto &ends = in ? src : dst, &next = in ? next_in : next_out;
        for (u32 e = (in ? head_in : head_out)[n]; e > base.edges; e = next[e - 1]) // older ones are in the base
            if (!f(e - 1, ends[e - 1])) return false;
        if (n < base.nodes) {
            const auto &at = in ? base.in_at : base.out_at, &rows = in ? base.in : base.out;
            for (u32 i = at[n], end = at[n + 1]; i < end; i++) {
                if (i + 8 < end) __builtin_prefetch(&ends[rows[i + 8]]);
                if (!f(rows[i], ends[rows[i]])) return false;
            }
        }
        return true;
    }
    // Rows of the nodes (or edges) that a scan saw, sorted.
    std::vector<u32> seen_in(u32 scan, bool edges) const;
    // search calls f(node) for the nodes whose value holds text (which must be lower case), until f returns false.
    void search(std::string_view lower, const std::function<bool(u32)>& f) const;
    // Each statement about a row: evidence ref, source, state, confidence, time.
    void statements(const Prov& p, const std::function<void(const Obs&)>& f) const;

    // save_columns calls f(column) for each saved column, in a fixed order.
    template <class F>
    void save_columns(F&& f) {
        f(id); f(val); f(type); f(nprov); f(src); f(dst); f(rel); f(eprov); f(text); f(obs); f(changes); f(seen); f(sig);
        for (HashIndex* x : {&by_id, &by_edge, &by_evid}) { f(x->cur.tags); f(x->cur.rows); f(x->old.tags); f(x->old.rows); }
        f(base.out_at); f(base.out); f(base.in_at); f(base.in);
    }
    std::string save_meta() const;
    void load_meta(std::string_view s);
    void loaded(); // after the columns are mapped

    static constexpr size_t kMaxNodes = size_t(1) << 28, kMaxEdges = size_t(1) << 30;

private:
    u64 mask_;
    std::vector<u64> type_seed_, rel_seed_;
    struct Memo { u32 node_type, node, type, rel, source, scan, evid; }; // node: the one it named last, of node_type
    std::vector<Memo> memo_; // what each string of the frame stands for, kNone = not looked up yet

    u64 edge_id(u32 s, u32 r, u32 d) const { return mum(id[s] ^ rel_seed_[r], id[d] ^ 0x8ebc6af09c88c6e3ull); }
    u32 lookup(u32 t, std::string_view v, u64& free_id) const;
    u32 add_type(Dict& d, std::vector<std::string>& cats, std::vector<u64>& seeds, std::vector<u64>& counts, std::string_view name, std::string_view cat);
    u32 put_string(std::string_view s);
    u32 evidence(const Frame& f, u32 s);
    u32 type_of(const Frame& f, u32 s) { u32& t = memo_[s].type; return t == kNone ? t = types.find(f.str[s]) : t; }
    u32 rel_of(const Frame& f, u32 s) { u32& t = memo_[s].rel; return t == kNone ? t = rels.find(f.str[s]) : t; }
    Prov prov(const Frame& f, const Rec& r, Status st);
    void fetch(const Frame& f, u32 from, u32 to);
    u32 node(const Frame& f, u32 t, u32 s, const Rec& r, bool own);
    void edge(const Frame& f, const Rec& r);
    void observe(Prov& p, const Prov& now, bool fresh, u32 row, bool edge);
    void saw(u32 scan, u32 row, bool edge);
};

inline char lower(char c) { return c >= 'A' && c <= 'Z' ? char(c + 32) : c; }
