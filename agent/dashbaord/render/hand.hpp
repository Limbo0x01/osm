// Hand turns mouse and keys into the camera's movement: the same in the window and in the browser.
#pragma once
#include <cstdio>

#include "renderer.hpp"

struct Hand {
    Eye c;

    void size(int w, int h) { c.w = std::max(1, w), c.h = std::max(1, h); }
    void press(double x, double y) { drag_ = true, moved_ = false, mx_ = x, my_ = y, dx_ = dy_ = 0; }
    void move(double x, double y) {
        if (!drag_) return;
        dx_ = x - mx_, dy_ = y - my_, moved_ |= std::abs(dx_) + std::abs(dy_) > 3;
        c.x -= dx_ / c.scale, c.y -= dy_ / c.scale, mx_ = x, my_ = y;
    }
    bool release() { return std::exchange(drag_, false) && !moved_; } // true: it was a click
    void zoom(double by, double x, double y, const SceneHead& h, double ui = 1) {
        if (h.unit > 0) to_ = std::clamp(to_ * by, fit(h) * .5, std::max(fit(h) * 2, 28 * ui / h.unit)), ax_ = x, ay_ = y;
    }
    void rescale(double k) { c.scale *= k, to_ *= k; } // the screen has other pixels now
    void push(double x, double y) { dx_ = -x * 30, dy_ = -y * 30; }
    void all(const SceneHead& h) { c.x = c.y = dx_ = dy_ = 0, to_ = fit(h), ax_ = c.w / 2., ay_ = c.h / 2.; }
    double worldx(double x) const { return c.x + (x - c.w / 2.) / c.scale; }
    double worldy(double y) const { return c.y + (y - c.h / 2.) / c.scale; }

    // step moves on by dt seconds and returns whether anything still moves.
    bool step(double dt, const SceneHead& h) {
        if (c.scale <= 0) c.scale = to_ = std::min(c.w, c.h) / 200.; // before the first scene says how large the graph is
        if (!met_ && h.extent > 0) met_ = true, c.scale = to_ = fit(h);
        if (!drag_ && std::abs(dx_) + std::abs(dy_) > .3) c.x -= dx_ / c.scale, c.y -= dy_ / c.scale, dx_ *= std::exp(-7 * dt), dy_ *= std::exp(-7 * dt); // it glides on
        else if (!drag_) dx_ = dy_ = 0;
        bool zooming = std::abs(std::log(to_ / c.scale)) > .001;
        if (zooming) { // the point under the mouse stays where it is
            double k = c.scale * std::pow(to_ / c.scale, 1 - std::exp(-12 * dt)), f = 1 / c.scale - 1 / k;
            c.x += (ax_ - c.w / 2.) * f, c.y += (ay_ - c.h / 2.) * f, c.scale = k;
        }
        return zooming || dx_ || dy_;
    }

private:
    bool drag_ = false, moved_ = false, met_ = false;
    double to_ = 0, mx_ = 0, my_ = 0, ax_ = 0, ay_ = 0, dx_ = 0, dy_ = 0;
    double fit(const SceneHead& h) const { return std::min(c.w, c.h) * .47 / std::max(h.extent, 1.); }
};

inline std::string note_of(const Renderer& r, double ms) {
    char s[160];
    std::snprintf(s, sizeof s, r.lost ? "the graph engine does not answer: open the graph again with /graph" : "%u nodes, %u edges   drawn: %llu and %llu   %.1f ms", r.head.nodes, r.head.edges,
                  (unsigned long long)r.stats.spots, (unsigned long long)r.stats.lines, ms);
    return s;
}
