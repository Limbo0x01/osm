// Picture answers viewers. It lays the graph out when the first one asks, and again, on another thread, when the graph
// has changed and somebody still looks. Nobody looks: no work.
#pragma once
#include <set>
#include <unordered_map>

#include "store.hpp"
#include "view.hpp"

// What an agent does at this moment. It is only shown, never kept.
struct Live {
    std::vector<std::pair<std::string, std::string>> nodes; // type and value of what it works on
    std::vector<std::string> news;                          // its latest calls, the newest last
    u64 count = 0;                                          // of changes
    bool still = false;                                     // the user wants no animation
    bool pixel = false;                                     // the user wants the look of a 16-bit game
    bool heard = false;                                     // an osm takes wishes
};
struct Mark { u16 bits = 0; Runs runs; bool operator==(const Mark&) const = default; };
using Marks = std::unordered_map<u64, Mark>; // by the nodes' IDs

// The nodes whose names hold a text: by rank, in the order of the ranks.
struct Found {
    std::string text;
    u64 version = 0; // of the view
    std::vector<u32> at;
};

// What the user did to the picture. Kept in a file of its own, by the nodes' IDs.
struct Edits {
    std::unordered_map<u64, std::pair<double, double>> moved; // its place from its parent, which moves along with that
    std::set<u64> hidden, deleted;
    u64 focus = 0; // not kept, like the next
    u32 how = 0;   // kWork, one of kOnly
    Shown shown(const Graph& g, const Layout& l, const Marks& marks = {}) const; // the user's changes for the nodes that l has
};

// compose answers from a view, without any of the above.
std::string compose(const Graph& g, const View& v, const Ask& a, const Live& now = {}, const Found& found = {});

class Picture {
public:
    Picture(const Store& s, std::string file) : store_(s), file_(std::move(file)) { load_edits(); }
    ~Picture();
    std::string answer(const Ask& a, std::string_view find = {});
    // live takes lines: "n TYPE VALUE" or "l TEXT", with tabs between. from: who says it. Once they are gone, so is it.
    void live(const void* from, std::string_view lines);
    void gone(const void* from) { if (std::lock_guard l(m_); from_ == from) from_ = nullptr, live_ = {{}, {}, live_.count + 1, live_.still, live_.pixel, live_.heard}; }
    void mark(std::string_view lines); // "TYPE VALUE BITS GUARD TECH OS", with tabs between, the last three may be missing: replaces what was said about these nodes
    std::string wish();                // the node that the user wants tested, "TYPE VALUE", once; mostly ""

private:
    const Store& store_;
    std::string file_; // of the layout
    std::mutex m_;
    std::shared_ptr<const View> view_;
    struct Alone { u64 id; double asked; std::shared_ptr<const View> view; };
    std::vector<Alone> alone_; // the views of those who look at one node only, while they do
    Live live_;
    const void* from_ = nullptr;
    Layout layout_; // only build touches it, and only one runs at a time
    std::thread t_;
    bool busy_ = false, saved_ = true;
    u64 at_ = 0; // the log's length that view_ knows
    double ended_ = 0, saved_at_ = 0, took_ = 0;

    Marks marks_;
    std::string wish_;
    double heard_ = -9; // when somebody last asked for a wish
    std::shared_ptr<const Found> found_ = std::make_shared<Found>();

    Edits edits_;
    std::vector<Edits> undo_;
    u64 edit_ = 0, edit_shown_ = 0; // how often edits_ changed, and what of it view_ knows
    bool edits_saved_ = true;
    double edits_saved_at_ = 0;
    // What holds for all graphs beside this one: it is so while the file is there, beside the graphs.
    struct Kept { u32 what; bool Live::*is; const char* file; };
    static constexpr Kept kKept[] = {{kStill, &Live::still, "graph-still"}, {kLook, &Live::pixel, "graph-16bit"}};
    bool seen_[std::size(kKept)] = {}; // the file was there at the last answer

    std::shared_ptr<const View> build(u64& at, const Edits& e, const Marks& marks, std::vector<Alone>& alone);
    std::shared_ptr<const View> alone(u64 id);
    void shown(std::shared_ptr<const View> v, const std::vector<Alone>& alone);
    void edit(const Ask& a);
    void load_edits();
    std::string kept_file(const Kept& k) const;
    bool kept(const Kept& k) const;
    void save_edits();
    void save();
};
