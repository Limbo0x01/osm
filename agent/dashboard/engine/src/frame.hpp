// The event frame: what producers send and what the log keeps, byte for byte. See docs/PROTOCOL.md.
// A frame holds a table of strings and fixed records that point into it, so reading one allocates nothing per event.
#pragma once
#include <string>
#include <unordered_map>
#include <vector>

#include "os.hpp"

enum class Op : u8 { Node = 1, Edge = 2, Prop = 3, Scan = 4, Evidence = 5, NodeType = 6, EdgeType = 7 };
enum class Status : u8 { Active = 0, Removed = 1, Refuted = 2 };
enum class State : u8 { Observed = 0, Inferred = 1, Hypothesis = 2 }; // the lower the stronger
enum class ScanStatus : u8 { Running = 0, Done = 1, Failed = 2 };

struct Rec {
    Op op;
    u8 status; // Status, or ScanStatus for a scan
    State state;
    u8 conf;                 // 0 to 100
    u32 a_type, a;           // the node, or an edge's source; a scan's, an evidence's or a new type's name
    u32 b_type, b;           // an edge's target; b: a property's key, a scan's target, an evidence's kind, a type's category
    u32 rel;                 // an edge's type; a property's value; where an evidence is kept
    u32 source, scan, evid;  // who said so, in which session, and what shows it. 0 = the empty string
    u32 time;                // unix seconds
};
static_assert(sizeof(Rec) == 40);

struct FrameHead {
    u32 magic; // "OGF" and the version
    u32 strings, records, bytes; // counts, and the length of all strings together, padded to 8
    u64 producer, seq;           // seq grows by producer: a frame that comes twice counts once
};
static_assert(sizeof(FrameHead) == 32);
constexpr u32 kFrameMagic = 0x0146474f;
constexpr size_t kMaxFrame = 64u << 20, kMaxValue = 8192;
constexpr u32 kMaxRecords = 16384; // a frame is applied at once, and readers wait that long

// Frame reads a payload. It checks every length and index, so what follows can trust them.
struct Frame {
    FrameHead head{};
    std::vector<std::string_view> str;
    const Rec* rec = nullptr;

    // Returns what is wrong, or "". p must be aligned to 8 and outlive the frame.
    std::string parse(const char* p, size_t n) {
        if (n < sizeof head) return "the frame is cut off";
        std::memcpy(&head, p, sizeof head);
        if (head.magic != kFrameMagic) return "not a frame of version 1";
        u64 lens = (u64(head.strings) * 4 + 7) / 8 * 8;
        if (head.strings == 0 || head.bytes % 8 || sizeof head + lens + head.bytes + u64(head.records) * sizeof(Rec) != n)
            return "the frame's length does not fit its counts";
        auto len = reinterpret_cast<const u32*>(p + sizeof head);
        const char* s = p + sizeof head + lens;
        str.clear();
        str.reserve(head.strings);
        u64 at = 0;
        for (u32 i = 0; i < head.strings; i++) {
            if (len[i] > kMaxValue || at + len[i] > head.bytes) return "a string is too long";
            str.emplace_back(s + at, len[i]);
            at += len[i];
        }
        if (!str[0].empty()) return "string 0 must be empty";
        rec = reinterpret_cast<const Rec*>(s + head.bytes);
        return "";
    }
};

class FrameWriter {
public:
    FrameWriter() { clear(); }
    void clear() { len_.assign(1, 0); bytes_.clear(); recs_.clear(); seen_.clear(); }
    size_t records() const { return recs_.size(); }

    u32 str(std::string_view s) {
        if (s.empty()) return 0;
        auto [it, fresh] = seen_.try_emplace(std::string(s), u32(len_.size()));
        if (fresh) len_.push_back(u32(s.size())), bytes_ += s;
        return it->second;
    }
    void add(const Rec& r) { recs_.push_back(r); }

    std::string finish(u64 producer, u64 seq) const {
        FrameHead h{kFrameMagic, u32(len_.size()), u32(recs_.size()), u32((bytes_.size() + 7) / 8 * 8), producer, seq};
        std::string out(reinterpret_cast<const char*>(&h), sizeof h);
        out.append(reinterpret_cast<const char*>(len_.data()), len_.size() * 4);
        out.resize((out.size() + 7) / 8 * 8);
        out += bytes_;
        out.resize((out.size() + 7) / 8 * 8);
        out.append(reinterpret_cast<const char*>(recs_.data()), recs_.size() * sizeof(Rec));
        return out;
    }

private:
    std::vector<u32> len_;
    std::string bytes_;
    std::vector<Rec> recs_;
    std::unordered_map<std::string, u32> seen_;
};
