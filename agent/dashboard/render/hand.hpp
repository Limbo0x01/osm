// Hand turns mouse and keys into the camera's movement: the same in the window and in the browser.
#pragma once
#include <cstdio>

#include "renderer.hpp"

struct Hand {
    Eye c;
    bool still = false; // go there at once: no gliding, no smooth zoom

    void size(int w, int h) { c.w = std::max(1, w), c.h = std::max(1, h); }
    void press(double x, double y) { drag_ = true, moved_ = false, mx_ = x, my_ = y, dx_ = dy_ = 0; }
    void move(double x, double y) {
        if (!drag_) return;
        dx_ = x - mx_, dy_ = y - my_, moved_ |= std::abs(dx_) + std::abs(dy_) > 3;
        c.x -= dx_ / c.scale, c.y -= dy_ / c.scale, mx_ = x, my_ = y;
    }
    bool release() { return dx_ = dy_ = 0, std::exchange(drag_, false) && !moved_; } // the picture stops where it is let go. true: it was a click
    void zoom(double by, double x, double y, const SceneHead& h, double ui = 1) {
        if (h.unit > 0) to_ = std::clamp(to_ * by, fit(h) * .5, std::max(fit(h) * 2, 28 * ui / h.unit)), ax_ = x, ay_ = y;
    }
    void rescale(double k) { c.scale *= k, to_ *= k; } // the screen has other pixels now
    void push(double x, double y) {
        if (still) c.x += x * 260 / c.scale, c.y += y * 260 / c.scale; // about as far as it would glide
        else dx_ = -x * 30, dy_ = -y * 30;
    }
    void all(const SceneHead& h) { go(h.cx, h.cy, fit(h)); }
    void go(double x, double y, double scale) { c.x = x, c.y = y, dx_ = dy_ = 0, to_ = scale, ax_ = c.w / 2., ay_ = c.h / 2.; }
    void found(const SceneHead& h) { go(h.fx, h.fy, std::min(c.w, c.h) * .4 / std::max(h.freach, 1.)); }
    void picked(const SceneHead& h) { go(h.x + h.picked_x / h.scale, h.y + h.picked_y / h.scale, std::max(c.scale, std::min(c.w, c.h) * .4 / 30)); }
    double worldx(double x) const { return c.x + (x - c.w / 2.) / c.scale; }
    double worldy(double y) const { return c.y + (y - c.h / 2.) / c.scale; }

    // step moves on by dt seconds and returns whether anything still moves.
    bool step(double dt, const SceneHead& h) {
        if (c.scale <= 0) c.scale = to_ = std::min(c.w, c.h) / 200.; // before the first scene says how large the graph is
        if (!met_ && h.extent > 0) met_ = true, all(h), c.scale = to_;
        if (!drag_ && !still && std::abs(dx_) + std::abs(dy_) > .3) c.x -= dx_ / c.scale, c.y -= dy_ / c.scale, dx_ *= std::exp(-7 * dt), dy_ *= std::exp(-7 * dt); // it glides on
        else if (!drag_) dx_ = dy_ = 0;
        bool zooming = std::abs(std::log(to_ / c.scale)) > .001;
        if (zooming) { // the point under the mouse stays where it is
            double k = c.scale * std::pow(to_ / c.scale, still ? 1 : 1 - std::exp(-12 * dt)), f = 1 / c.scale - 1 / k;
            c.x += (ax_ - c.w / 2.) * f, c.y += (ay_ - c.h / 2.) * f, c.scale = k;
        }
        return zooming || dx_ || dy_;
    }

private:
    bool drag_ = false, moved_ = false, met_ = false;
    double to_ = 0, mx_ = 0, my_ = 0, ax_ = 0, ay_ = 0, dx_ = 0, dy_ = 0;
    double fit(const SceneHead& h) const { return std::min(c.w, c.h) * .47 / std::max(h.extent, 1.); }
};

// Desk is what mouse and keys do, the same in the window and in the browser. A node goes where it is dragged; elsewhere a
// drag moves the picture. x, y: pixels of the screen.
struct Desk {
    Hand hand;
    Renderer& r;
    explicit Desk(Renderer& to) : r(to) {}

    void left(double x, double y) {
        if (!r.menu.empty()) {
            const int i = r.item(x, y);
            if (i >= 0) return r.act(r.menu[size_t(i)].what);
            r.menu.clear();
        }
        if ((node_ = r.hit(hand.c, x, y))) r.grab(hand.worldx(x), hand.worldy(y)), far_ = false, x_ = x, y_ = y;
        else hand.press(x, y);
    }
    void right(double x, double y) { r.menu_at_x = x, r.menu_at_y = y, r.pick(hand.worldx(x), hand.worldy(y), true); }
    void move(double x, double y) {
        if (!r.menu.empty()) r.at_item = r.item(x, y);
        if (!node_) return hand.move(x, y);
        far_ |= std::abs(x - x_) + std::abs(y - y_) > 4 * r.ui();
        if (far_) r.drag(hand.worldx(x), hand.worldy(y));
    }
    void up(double x, double y) {
        if (std::exchange(node_, false)) { if (far_) r.drag(hand.worldx(x), hand.worldy(y)); }
        else if (hand.release()) r.pick(hand.worldx(x), hand.worldy(y));
    }
    void twice(double x, double y) { node_ = false, hand.release(), r.open(hand.worldx(x), hand.worldy(y)); } // a double click
    void lost() { node_ = false, hand.release(); } // the button went up elsewhere
    // toggles: such a key, held down, would go on and off.
    static bool toggles(char k) { return k == 'm' || k == 'g' || k == 'w' || (k >= '1' && k <= '4') || std::any_of(std::begin(kJobs), std::end(kJobs), [&](auto& j) { return j.key[0] + 32 == k; }); }
    // key takes a letter in lower case; "" is the Delete key. It returns whether it means anything.
    bool key(std::string_view k) {
        const bool on = r.head.picked;
        if (k == "f") hand.all(r.head);
        else if (k == "a") r.act(kShow);
        else if (k == "z") r.act(kUndo);
        else if (k == "m") r.act(kStill);
        else if (k == "g") r.act(kLook);
        else if (k == "s" && on) r.act(kFocus);
        else if (k == "h" && on) r.act(kHide);
        else if (k == "" && on) r.act(kDelete);
        else if (k == "w") r.act(kWork);
        else if (k.size() == 1 && k[0] >= '1' && k[0] <= '4') r.act(Renderer::kFilters[k[0] - '1'].what);
        else {
            for (auto& j : kJobs) if (k.size() == 1 && j.key[0] + 32 == k[0] && r.head.can & j.what) return r.act(j.what), true;
            return false;
        }
        return true;
    }
    // typed takes a key first, by its name in the browser: "/", "Enter". It returns whether the search has used it.
    bool typed(std::string_view k) {
        if (!r.typing) {
            if (k == "/") return r.menu.clear(), r.typing = true;
            if (r.find.empty() || !r.menu.empty()) return false;
            if (k == "Escape") return r.find.clear(), true;
            if (k == "Enter" || k == "n" || k == "N") return r.act(kNext), true;
            return false;
        }
        if (k == "Escape") r.find.clear(), r.typing = false;
        else if (k == "Enter") { r.typing = false; if (!r.find.empty()) r.act(kNext); }
        else if (k == "Backspace") { if (!r.find.empty()) r.find.pop_back(); }
        else if (k.size() == 1 && k[0] >= ' ' && k[0] < 127) { if (r.find.size() < kMaxFind) r.find += k; }
        else return k == "Delete";
        return true;
    }
    // follow is to be called for each frame, and says whether there is something new to draw.
    bool follow(double now) {
        const bool fresh = r.follow(hand.c, now);
        hand.still = r.still;
        if (const auto to = r.to_fly(); to == Renderer::kToAll) hand.all(r.head);
        else if (to == Renderer::kToFound) hand.found(r.head);
        else if (to == Renderer::kToPicked && r.head.picked) hand.picked(r.head);
        return fresh;
    }

private:
    bool node_ = false, far_ = false; // a node is held; the pointer has moved, so it is no click
    double x_ = 0, y_ = 0;
};

inline std::string note_of(const Renderer& r, double ms) {
    char s[400], hidden[60] = "", news[80] = "";
    std::string only;
    for (auto& f : Renderer::kFilters)
        if (r.head.how & f.what) only = r.head.how & kNothing ? std::string(f.none) + ", so all is shown   " : "o" + std::string(f.menu + 1) + " (" + f.key + ")   ";
    if (r.head.fresh + r.head.missing) {
        int n = std::snprintf(news, sizeof news, "%u new", r.head.fresh);
        if (r.head.missing) n += std::snprintf(news + n, sizeof news - size_t(n), ", %u gone", r.head.missing);
        std::snprintf(news + n, sizeof news - size_t(n), " since last time (4)   ");
    }
    if (r.head.hidden) std::snprintf(hidden, sizeof hidden, "%s%u hidden (A shows all)   ", r.head.focus ? "focus, " : "", r.head.hidden);
    std::snprintf(s, sizeof s, r.lost ? "the graph engine does not answer: open the graph again with /graph" : "%s%s%s%s%u nodes, %u edges   drawn: %llu and %llu   %.1f ms", r.calm ? "" : r.still ? "animation off (M)   " : "animation on (M)   ", only.c_str(), hidden, news, r.head.nodes, r.head.edges,
                  (unsigned long long)r.stats.spots, (unsigned long long)r.stats.lines, ms);
    return s;
}
