// Source gets scenes without holding up the drawing. One question at a time.
#pragma once
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

#include "../engine/src/scene.hpp"

#ifdef __EMSCRIPTEN__
#include <emscripten.h>

extern "C" void graph_wake(); // web.cpp: there is something to look at

EM_JS(void, fetch_scene, (void* to, const void* ask, int n), {
    fetch("scene", {method: "POST", body: HEAPU8.slice(ask, ask + n)})
        .then(r => r.ok ? r.arrayBuffer() : new ArrayBuffer(0), () => new ArrayBuffer(0))
        .then(b => {
            const p = _malloc(b.byteLength + 1);
            HEAPU8.set(new Uint8Array(b), p);
            _graph_got(to, p, b.byteLength);
            _free(p);
        });
});

// The page asks the program that served it (internal/graph in OSM), which passes it on to the engine.
class Source {
public:
    void ask(const std::string& m) { fetch_scene(this, m.data(), int(m.size())); } // an Ask, and what to find
    std::optional<std::string> take() { return std::exchange(got_, std::nullopt); }
    void got(const char* p, int n) { got_.emplace(p, size_t(n)); }

private:
    std::optional<std::string> got_;
};
#else
#include <condition_variable>
#include <thread>

class Source {
public:
    using Get = std::function<std::string(const std::string&)>; // from an Ask and what to find; "" = no answer
    explicit Source(Get g) : get_(std::move(g)), t_([this] { work(); }) {}
    ~Source() {
        { std::lock_guard l(m_); stop_ = true; }
        c_.notify_one();
        t_.join();
    }
    void ask(std::string m) {
        { std::lock_guard l(m_); ask_ = std::move(m); }
        c_.notify_one();
    }
    std::optional<std::string> take() { std::lock_guard l(m_); return std::exchange(got_, std::nullopt); }

private:
    Get get_;
    std::mutex m_;
    std::condition_variable c_;
    std::optional<std::string> ask_;
    std::optional<std::string> got_;
    bool stop_ = false;
    std::thread t_;
    void work() {
        std::unique_lock l(m_);
        for (;;) {
            c_.wait(l, [&] { return stop_ || ask_; });
            if (stop_) return;
            const std::string a = *std::exchange(ask_, std::nullopt);
            l.unlock();
            std::string s = get_(a);
            l.lock();
            got_ = std::move(s);
        }
    }
};
#endif
