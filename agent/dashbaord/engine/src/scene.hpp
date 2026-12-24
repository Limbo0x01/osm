// What a viewer asks the engine for, and what it gets: one part of the picture, ready to draw. The viewer never has the
// graph, so a browser tab stays small whatever the graph's size. Little endian, as these structs lie in memory.
#pragma once
#include <cstdint>

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;

struct Spot { float x, y, r; u32 color; };          // color: 0xAABBGGRR
struct Line { float x0, y0, x1, y1; u32 c0, c1; };
struct Word { float x, y, r; u32 len : 31, dim : 1; }; // r: of its node, the text goes below; dim: of something that isn't theirs

enum : u32 { kPick = 1, kCoarse = 2, kIfNew = 4,
    // What the user does with the picked node. It is kept, for every viewer. kMove: it goes to px, py, and what hangs on it
    // comes along; kFirst: this begins a move. kShow: nothing is hidden any more, but what was deleted stays away.
    kMove = 8, kFirst = 16, kHide = 32, kDelete = 64, kFocus = 128, kShow = 256, kUndo = 512,
    kStill = 1024,   // turns animation off, or on again: for every viewer and every graph beside this one
    kWork = 2048,    // colors say how far the work on a host is, or what a node is again
    // Only these, what hangs on them, and the way to them; the same once more: everything again.
    kFindings = 1 << 12, kAlive = 1 << 13, kScoped = 1 << 14, kNews = 1 << 15, kOnly = kFindings | kAlive | kScoped | kNews,
    kTest = 1 << 16, // the picked node goes to the osm that feeds the graph, which asks its user
    kNext = 1 << 17, // the match after the picked node becomes the picked one
    kNothing = 1 << 18 }; // only in an answer: the filter would leave nothing, so it hides nothing
struct Ask {
    double x, y, scale;  // the middle, in the layout's units, and pixels per unit
    double pixels;       // how many pixels edges may touch
    double px, py;       // with kPick: the node here becomes the picked one
    u64 picked, version; // the picked node's ID, or 0. With kIfNew: only if there is a newer picture than version
    int32_t w, h;
    u32 flags, ui; // ui: screen pixels per 100 of the size that text is meant to have; 0 = 100
};
static_assert(sizeof(Ask) == 80);
constexpr u32 kMaxFind = 64; // bytes that may follow an Ask: show the nodes whose names hold them

// What osm says about a node, one byte. The picture shows it; it is not part of the graph.
enum : u8 { kLives = 1, kInScope = 2, kOutside = 4, kLooked = 8, kTested = 16, kFinding = 32, kNew = 64, kMissing = 128 };

// Then spots, lines, the picked node's links, the nodes that an agent works on now, words, text. The first 4 words are
// about the picked node, if there is one; then come `news` lines of what the agent does.
struct SceneHead {
    u32 magic, same; // same: nothing new, nothing follows
    u32 spots, lines, links, words, text;
    u32 nodes, edges, picked_color;
    float picked_x, picked_y, picked_r, ms;
    u64 version, picked;
    double x, y, scale; // what the scene is for. Its places are pixels from the middle
    double extent, unit; // all lies within extent of cx,cy; radius of the smallest node
    u32 live, news;
    u32 hidden, focus; // nodes that the user has hidden; focus: all but one node and what is around it
    double cx, cy;     // the middle of what is shown; extent is from there
    u32 still, how;    // still: nothing is to move by itself; how: kWork, one of kOnly, kNothing
    u32 found, can;    // nodes that match; can: kTest if the picked node can be tested
    u32 fresh, missing; // since the user's last visit: new nodes, and hosts that are no longer there
    double fx, fy, freach; // all matches lie within freach of here
    u32 rings, spare; // so many of the spots, the first ones, are no nodes but lie behind them
};
static_assert(sizeof(SceneHead) == 200);
constexpr u32 kSceneMagic = 0x0553474f; // "OGS", 5. Another number for each change of these structs: internal/graph replaces an engine that has another one
