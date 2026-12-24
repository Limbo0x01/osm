// Picture answers viewers. It lays the graph out when the first one asks, and again, on another thread, when the graph
// has changed and somebody still looks. Nobody looks: no work.
#pragma once
#include "store.hpp"
#include "view.hpp"

// compose answers from a view, without any of the above.
std::string compose(const Graph& g, const View& v, const Ask& a);

class Picture {
public:
    Picture(const Store& s, std::string file) : store_(s), file_(std::move(file)) {}
    ~Picture();
    std::string answer(const Ask& a);

private:
    const Store& store_;
    std::string file_; // of the layout
    std::mutex m_;
    std::shared_ptr<const View> view_;
    Layout layout_; // only build touches it, and only one runs at a time
    std::thread t_;
    bool busy_ = false, saved_ = true;
    u64 at_ = 0; // the log's length that view_ knows
    double ended_ = 0, saved_at_ = 0, took_ = 0;

    std::shared_ptr<const View> build(u64& at);
    void save();
};
