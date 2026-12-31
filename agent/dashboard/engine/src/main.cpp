// osm-graph serve DIR [-]        runs the engine on DIR/sock until SIGINT or SIGTERM; with -, also until its input ends
// osm-graph test DIR NODES [-]   the same on a made-up graph with five times as many edges, which is only in memory
// osm-graph query DIR OP [k=v]   asks a running engine
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <algorithm>
#include <cstdio>
#include <list>

#include "../bench/synthetic.hpp"
#include "picture.hpp"
#include "query.hpp"
#include "store.hpp"

namespace {

// A message: this head, then len bytes.
struct Head { u32 len; u8 kind, zero[3]; };
enum : u8 { kEvents = 1, kQuery = 2, kAsk = 3, kLive = 4, kMark = 5, kWish = 6, kDone = 0x81, kAnswer = 0x82, kScene = 0x83, kRefused = 0xfe, kFailed = 0xff };
constexpr size_t kMaxQuery = 1 << 20, kMaxClients = 64;

struct Sock {
    int fd = -1;
    explicit Sock(int f) : fd(f) {}
    Sock(const Sock&) = delete;
    ~Sock() { if (fd >= 0) close(fd); }
    bool get(void* p, size_t n) const {
        for (auto c = static_cast<char*>(p); n;) {
            ssize_t k = recv(fd, c, n, 0);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) return false;
            c += k, n -= size_t(k);
        }
        return true;
    }
    bool put(u8 kind, std::string_view s) const {
        Head h{u32(s.size()), kind, {}};
        std::string m(reinterpret_cast<const char*>(&h), sizeof h);
        m += s;
        for (std::string_view v = m; !v.empty();) {
            ssize_t k = send(fd, v.data(), v.size(), MSG_NOSIGNAL);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) return false;
            v.remove_prefix(size_t(k));
        }
        return true;
    }
};

sockaddr_un address(const std::string& dir) {
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::string p = dir + "/sock";
    if (p.size() >= sizeof a.sun_path) throw std::runtime_error("the path is too long for a socket: " + p);
    std::memcpy(a.sun_path, p.data(), p.size());
    return a;
}

// A question is the op, then keys and values: each a u32 length and bytes.
std::string answer(const Store& s, std::string_view m) {
    std::vector<std::string> w;
    while (!m.empty()) {
        u32 n;
        if (m.size() < 4) throw std::invalid_argument("the question is cut off");
        std::memcpy(&n, m.data(), 4);
        m.remove_prefix(4);
        if (n > m.size()) throw std::invalid_argument("the question is cut off");
        w.emplace_back(m.substr(0, n));
        m.remove_prefix(n);
    }
    if (w.size() % 2 == 0) throw std::invalid_argument("a question is an op, then pairs of key and value");
    Args args;
    for (size_t i = 1; i < w.size(); i += 2) args.emplace_back(w[i], w[i + 1]);
    return query(s, w[0], args);
}

void talk(Store& store, Picture& picture, const Sock& c) {
    struct Bye { Picture& p; const void* who; ~Bye() { p.gone(who); } } bye{picture, &c};
    std::vector<u64> buf; // aligned for the frame
    for (Head h; c.get(&h, sizeof h);) {
        if (h.kind < kEvents || h.kind > kWish || h.len > (h.kind == kEvents ? kMaxFrame : kMaxQuery)) {
            c.put(kRefused, "unknown or too large message");
            return;
        }
        std::string out;
        u8 kind = h.kind == kEvents || h.kind == kLive || h.kind == kMark ? kDone : h.kind == kAsk ? kScene : kAnswer;
        try {
            buf.resize(h.len / 8 + 1);
            if (!c.get(buf.data(), h.len)) return;
            auto p = reinterpret_cast<const char*>(buf.data());
            if (h.kind == kEvents) {
                u64 at = store.ingest(p, h.len);
                out.assign(reinterpret_cast<const char*>(&at), sizeof at);
            } else if (h.kind == kAsk) {
                if (h.len < sizeof(Ask) || h.len > sizeof(Ask) + kMaxFind) throw std::invalid_argument("that is no view");
                out = picture.answer(*reinterpret_cast<const Ask*>(p), {p + sizeof(Ask), h.len - sizeof(Ask)});
            } else if (h.kind == kLive) {
                picture.live(&c, {p, h.len});
            } else if (h.kind == kMark) {
                picture.mark({p, h.len});
            } else if (h.kind == kWish) {
                out = picture.wish();
            } else {
                out = answer(store, {p, h.len});
            }
        } catch (const BadFrame& e) { kind = kRefused, out = e.what(); } // don't send it again
        catch (const std::invalid_argument& e) { kind = kRefused, out = e.what(); }
        catch (const std::exception& e) { kind = kFailed, out = e.what(); } // try again later
        if (!c.put(kind, out)) return;
        if (buf.size() > (1 << 17)) buf = {}; // a large import is no reason to keep its memory
    }
}

int serve(const std::string& dir, bool input, u32 test = 0) {
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGINT);
    sigaddset(&stop, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stop, nullptr); // before any thread starts
    timespec tick{0, 0};
    auto over = [&] { // whoever started it has gone, or stops it
        pollfd p{input ? 0 : -1, POLLIN, 0};
        char c;
        return (poll(&p, 1, 0) > 0 && read(0, &c, 1) <= 0) || sigtimedwait(&stop, nullptr, &tick) > 0;
    };
    Store store(dir, test ? Store::Options{false, false, 0, false} : Store::Options());
    if (test) {
        Generator g;
        FrameWriter w;
        struct Over {};
        try {
            g.fill(test, test * 5, w, [&] { if (over()) throw Over(); g.send(store, w), w.clear(); },
                   [&] { return store.read([](const Graph& x) { return x.edges(); }); });
        } catch (Over) { return 0; }
        store.compact();
    }
    if (!store.note().empty()) std::fprintf(stderr, "osm-graph: %s\n", store.note().c_str());
    Picture picture(store, dir + "/layout");
    auto a = address(dir);
    unlink(a.sun_path); // DIR/lock is ours, so a socket that lies there is dead
    Sock l(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (l.fd < 0 || bind(l.fd, reinterpret_cast<sockaddr*>(&a), sizeof a) || chmod(a.sun_path, 0600) || listen(l.fd, 64)) os_fail(a.sun_path);

    struct Client { explicit Client(int fd) : sock(fd) {} Sock sock; std::atomic<bool> over = false; std::thread t; };
    std::list<Client> clients;
    std::printf("osm-graph: %s\n", a.sun_path);
    std::fflush(stdout);
    for (;;) {
        pollfd p[2] = {{l.fd, POLLIN, 0}, {input ? 0 : -1, POLLIN, 0}};
        int ready = poll(p, 2, 200);
        if (char c; p[1].revents && read(0, &c, 1) <= 0) break;
        if (sigtimedwait(&stop, nullptr, &tick) > 0) break;
        clients.remove_if([](Client& c) { if (c.over) c.t.join(); return c.over.load(); });
        if (ready <= 0 || !p[0].revents) continue;
        int fd = accept4(l.fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) continue;
        if (clients.size() >= kMaxClients) { Sock(fd).put(kFailed, "too many clients"); continue; }
        Client& c = clients.emplace_back(fd);
        c.t = std::thread([&store, &picture, &c] {
            try { talk(store, picture, c.sock); } catch (...) {} // out of memory for a reply: drop the client, not the engine
            shutdown(c.sock.fd, SHUT_RDWR);
            c.over = true;
        });
    }
    for (auto& c : clients) shutdown(c.sock.fd, SHUT_RD); // each finishes what it is doing
    for (auto& c : clients) c.t.join();
    unlink(a.sun_path);
    return 0;
}

int ask(const std::string& dir, int n, char** w) {
    std::string m;
    auto put = [&](std::string_view s) { u32 k = u32(s.size()); m.append(reinterpret_cast<const char*>(&k), 4); m += s; };
    put(w[0]);
    for (int i = 1; i < n; i++) {
        std::string_view s = w[i];
        size_t eq = s.find('=');
        if (eq == s.npos) throw std::runtime_error("arguments are key=value");
        put(s.substr(0, eq));
        put(s.substr(eq + 1));
    }
    auto a = address(dir);
    Sock c(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (c.fd < 0 || connect(c.fd, reinterpret_cast<sockaddr*>(&a), sizeof a)) os_fail("no engine at " + std::string(a.sun_path));
    Head h;
    if (!c.put(kQuery, m) || !c.get(&h, sizeof h)) throw std::runtime_error("the engine hung up");
    std::string out(h.len, 0);
    if (!c.get(out.data(), out.size())) throw std::runtime_error("the engine hung up");
    std::fprintf(h.kind == kAnswer ? stdout : stderr, "%s\n", out.c_str());
    return h.kind != kAnswer;
}

} // namespace

int main(int argc, char** argv) try {
    std::string cmd = argc > 2 ? argv[1] : "";
    if (cmd == "serve" && (argc == 3 || (argc == 4 && std::string(argv[3]) == "-"))) return serve(argv[2], argc == 4);
    if (cmd == "test" && (argc == 4 || (argc == 5 && std::string(argv[4]) == "-"))) {
        const int n = std::atoi(argv[3]);
        if (n < 1000 || n > 10000000) throw std::runtime_error("NODES is from 1000 to 10000000");
        return serve(argv[2], argc == 5, u32(n));
    }
    if (cmd == "query" && argc > 3) return ask(argv[2], argc - 3, argv + 3);
    std::fprintf(stderr, "usage: osm-graph serve DIR [-]\n       osm-graph test DIR NODES [-]\n       osm-graph query DIR OP [key=value ...]\n");
    return 2;
} catch (const std::exception& e) {
    std::fprintf(stderr, "osm-graph: %s\n", e.what());
    return 1;
}
