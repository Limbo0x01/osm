#pragma once
#include <chrono>
#include <cstdio>
#include <random>

#include "store.hpp"

using Clock = std::chrono::steady_clock;
inline double since(Clock::time_point t) { return std::chrono::duration<double>(Clock::now() - t).count(); }

// ---- the synthetic graph. Node i's type depends on i % 200 and its name on i alone, so nothing has to be kept.

struct Kind { const char *type, *rel; int share, parent; bool from_parent; }; // the edge to its parent, and which way it goes
constexpr Kind kKinds[] = {
    {"domain", "", 1, 0, false},
    {"subdomain", "BELONGS_TO", 50, 0, false},
    {"ip", "RESOLVES_TO", 24, 1, true},
    {"port", "HOSTS", 24, 2, true},
    {"service", "RUNS", 10, 3, true},
    {"library", "USES", 1, 1, true},
    {"url", "CONTAINS", 60, 1, true},
    {"api_endpoint", "CONTAINS", 24, 1, true},
    {"parameter", "HAS_PARAMETER", 5, 7, true},
    {"security_finding", "AFFECTED_BY", 1, 7, true},
};
constexpr u32 kPeriod = 200;

struct Shape {
    u8 kind[kPeriod];
    u32 first[std::size(kKinds)];
    Shape() {
        u32 at = 0;
        for (size_t k = 0; k < std::size(kKinds); k++) {
            first[k] = at;
            for (int i = 0; i < kKinds[k].share; i++) kind[at++] = u8(k);
        }
        if (at != kPeriod) std::abort();
    }
    // Some node of a kind, no later than i's period.
    u32 pick(int k, u32 i, std::mt19937_64& rnd) const { return u32(rnd() % (i / kPeriod + 1)) * kPeriod + first[k] + u32(rnd() % u32(kKinds[k].share)); }
    std::string name(u32 i) const {
        char b[160];
        u32 h = i * 2654435761u, d = i / kPeriod;
        static const char* words[] = {"api", "shop", "mail", "vpn", "dev", "staging", "portal", "cdn", "auth", "grafana", "jenkins", "files"};
        auto w = words[h >> 8 & 0xffff ? (h >> 8) % 12 : 0];
        switch (kind[i % kPeriod]) {
        case 0: std::snprintf(b, sizeof b, "corp%u.example", d); break;
        case 1: std::snprintf(b, sizeof b, "%s-%u.corp%u.example", w, i, d); break;
        case 2: std::snprintf(b, sizeof b, "%u.%u.%u.%u", 11 + (i >> 24), i >> 16 & 255, i >> 8 & 255, i & 255); break;
        case 3: std::snprintf(b, sizeof b, "%u.%u.%u.%u:%u/tcp", 11 + (i >> 24), i >> 16 & 255, i >> 8 & 255, i & 255, h % 65535 + 1); break;
        case 4: std::snprintf(b, sizeof b, "%s service %u", w, i); break;
        case 5: std::snprintf(b, sizeof b, "lib%s %u.%u.%u", w, h % 9, d % 1000, i); break;
        case 6: std::snprintf(b, sizeof b, "https://%s-%u.corp%u.example/%s/%u?page=%u", w, i, d, words[(h >> 16) % 12], h % 100000, h % 50); break;
        case 7: std::snprintf(b, sizeof b, "GET /v%u/%s/%u/{id}", h % 4, w, i); break;
        case 8: std::snprintf(b, sizeof b, "%s_id_%u", w, i); break;
        default: std::snprintf(b, sizeof b, "Missing authorization on %s #%u", w, i);
        }
        return b;
    }
};

struct Generator {
    Shape shape;
    std::mt19937_64 rnd{42};
    std::vector<u64> buf;
    u64 seq = 0;
    double spent = 0; // making frames, which is not the engine's time

    // One frame through ingest. Returns the engine's seconds.
    double send(Store& s, const FrameWriter& w) {
        auto b = w.finish(1, ++seq);
        buf.resize(b.size() / 8 + 1);
        std::memcpy(buf.data(), b.data(), b.size());
        auto t = Clock::now();
        s.ingest(reinterpret_cast<const char*>(buf.data()), b.size());
        return since(t);
    }
    Rec rec(FrameWriter& w, Op op, u32 i) {
        char e[24];
        std::snprintf(e, sizeof e, "step-%u", i / 50); // an answer brings about 50 facts
        return {op, 0, State(rnd() % 10 < 8 ? 0 : 1 + rnd() % 2), u8(50 + rnd() % 51), 0, 0, 0, 0, 0, w.str(rnd() % 2 ? "crtsh" : "httpx"), w.str("scan-" + std::to_string(i / 100000)), w.str(e), 1798000000 + i / 100};
    }
    void end(FrameWriter& w, Rec& r, bool b, u32 i) {
        auto t = w.str(kKinds[shape.kind[i % kPeriod]].type), v = w.str(shape.name(i));
        (b ? r.b_type : r.a_type) = t, (b ? r.b : r.a) = v;
    }
    void link(FrameWriter& w, u32 child) { // to a parent of the right kind
        auto& k = kKinds[shape.kind[child % kPeriod]];
        u32 parent = shape.pick(k.parent, child, rnd);
        if (parent == child) return;
        Rec r = rec(w, Op::Edge, child);
        r.rel = w.str(k.rel);
        end(w, r, !k.from_parent, parent);
        end(w, r, k.from_parent, child);
        w.add(r);
    }
    // fill makes N nodes and E edges. flush takes w in and clears it; edges() says how many the graph has.
    template <class Flush, class Edges>
    void fill(u32 N, u32 E, FrameWriter& w, Flush&& flush, Edges&& edges) {
        for (u32 i = 0; i < N; i++) { // as recon finds them: an asset, and its link to what is known
            Rec r = rec(w, Op::Node, i);
            end(w, r, false, i);
            w.add(r);
            if (shape.kind[i % kPeriod]) link(w, i);
            if (w.records() >= 4096) flush();
        }
        flush();
        while (edges() < E) { // then more links between them, some of which are repeats
            for (u32 left = std::min(4096u, E - edges()); left; left--) {
                u32 i = u32(rnd() % N);
                if (shape.kind[i % kPeriod]) link(w, i);
            }
            flush();
        }
    }
};
