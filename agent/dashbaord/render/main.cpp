// graph-view DIR [--only ID]            a window on the engine that runs on DIR; of one node and what is around it
// graph-view [NODES:EDGES]              a window with a synthetic graph (1000000:5000000)
// graph-view NODES:EDGES --bench GPU    frame times without a window; GPU is a part of its name: 4090, Intel, llvmpipe
//            [--size WxH] [--shots DIR] also pictures, as .ppm; [--16bit] in that look
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <fstream>

#include "../engine/bench/synthetic.hpp"
#include "../engine/src/picture.hpp"
#include "hand.hpp"

// After ours: Xlib has macros called Status and None.
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <X11/Xatom.h>
#include <X11/XKBlib.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>

static double clock_s() { static auto t = Clock::now(); return since(t); }

static void synthetic(Graph& g, u32 N, u32 E) {
    Generator gen;
    FrameWriter w;
    std::vector<u64> buf;
    u64 seq = 0;
    gen.fill(N, E, w, [&] {
        auto b = w.finish(1, ++seq);
        buf.resize(b.size() / 8 + 1);
        std::memcpy(buf.data(), b.data(), b.size());
        Frame f;
        if (auto e = f.parse(reinterpret_cast<const char*>(buf.data()), b.size()); !e.empty()) throw std::runtime_error(e);
        g.apply(f);
        w.clear();
    }, [&] { return g.edges(); });
    g.adopt(Graph::compact(g, g.nodes(), g.edges()));
}

// From an engine: docs/PROTOCOL.md. It connects again after a loss.
static Source::Get engine(const std::string& dir) {
    auto fd = std::make_shared<int>(-1);
    return [=](const std::string& ask) -> std::string {
        auto all = [&](auto f, void* p, size_t n) {
            for (auto c = static_cast<char*>(p); n;) { ssize_t k = f(*fd, c, n, MSG_NOSIGNAL); if (k <= 0) return false; c += k, n -= size_t(k); }
            return true;
        };
        if (*fd < 0) {
            sockaddr_un at{};
            at.sun_family = AF_UNIX;
            std::string p = dir + "/sock";
            if (p.size() >= sizeof at.sun_path) return "";
            std::memcpy(at.sun_path, p.data(), p.size());
            *fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (connect(*fd, reinterpret_cast<sockaddr*>(&at), sizeof at)) { close(*fd), *fd = -1; return ""; }
        }
        u32 h[2] = {u32(ask.size()), 3};
        std::string m = std::string(reinterpret_cast<const char*>(h), sizeof h) + ask;
        std::string s;
        if (all(send, m.data(), m.size()) && all(recv, h, sizeof h) && (s.resize(h[0]), all(recv, s.data(), s.size()))) return (h[1] & 255) == 0x83 ? s : "";
        close(*fd), *fd = -1;
        return "";
    };
}

// From a graph of our own, which finds nothing by name.
static Source::Get local(const Graph& g, const View& v, bool pixel) {
    return [&, pixel](const std::string& m) { Ask a; std::memcpy(&a, m.data(), sizeof a); return compose(g, v, a, {.pixel = pixel}); };
}

static EGLConfig config(EGLDisplay d, EGLint surface) {
    EGLint want[] = {EGL_SURFACE_TYPE, surface, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT, EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_NONE}, n = 0;
    EGLConfig c;
    if (!eglChooseConfig(d, want, &c, 1, &n) || !n) throw std::runtime_error("no OpenGL ES 3 here");
    return c;
}
static EGLContext context(EGLDisplay d, EGLConfig c) {
    EGLint v[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
    EGLContext x = eglCreateContext(d, c, EGL_NO_CONTEXT, v);
    if (x == EGL_NO_CONTEXT) throw std::runtime_error("no OpenGL ES 3 context");
    return x;
}

// ---- without a window

static void headless(const std::string& gpu) {
    auto devices = PFNEGLQUERYDEVICESEXTPROC(eglGetProcAddress("eglQueryDevicesEXT"));
    auto display = PFNEGLGETPLATFORMDISPLAYEXTPROC(eglGetProcAddress("eglGetPlatformDisplayEXT"));
    EGLDeviceEXT all[16];
    EGLint n = 0;
    if (!devices || !display || !devices(16, all, &n)) throw std::runtime_error("EGL cannot list the GPUs");
    for (int i = 0; i < n; i++) {
        EGLDisplay d = display(EGL_PLATFORM_DEVICE_EXT, all[i], nullptr);
        if (!eglInitialize(d, nullptr, nullptr)) continue;
        eglBindAPI(EGL_OPENGL_ES_API);
        try {
            eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, context(d, config(d, EGL_PBUFFER_BIT)));
        } catch (const std::exception&) { continue; }
        if (std::string(reinterpret_cast<const char*>(glGetString(GL_RENDERER))).find(gpu) != std::string::npos) return;
        eglTerminate(d);
    }
    throw std::runtime_error("no GPU called " + gpu);
}

static void finish() { u32 px; glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, &px); } // waits for the GPU

static int bench(const Graph& g, const View& v, const std::string& gpu, int w, int h, const std::string& shots, bool pixel) {
    headless(gpu);
    GLuint fb, rb;
    glGenFramebuffers(1, &fb), glGenRenderbuffers(1, &rb);
    glBindRenderbuffer(GL_RENDERBUFFER, rb);
    glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, w, h);
    glBindFramebuffer(GL_FRAMEBUFFER, fb);
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, rb);
    auto t0 = Clock::now();
    Source source(local(g, v, pixel));
    Renderer r(source);
    finish();
    std::printf("%s, %dx%d, ready in %.2f s\n", reinterpret_cast<const char*>(glGetString(GL_RENDERER)), w, h, since(t0));

    Eye all{0, 0, std::min(w, h) * .47 / v.extent, w, h};
    auto draw = [&](const Eye& c) { double now = clock_s(); r.follow(c, now), r.draw(c, now, "osm graph"), finish(); };
    auto shot = [&](const char* name, Eye c) {
        for (int i = 0; i < 90; i++) draw(c), usleep(4000);
        std::vector<u8> px(size_t(w * h) * 4);
        glReadPixels(0, 0, w, h, GL_RGBA, GL_UNSIGNED_BYTE, px.data());
        std::ofstream f(shots + "/" + name + ".ppm", std::ios::binary);
        f << "P6 " << w << " " << h << " 255\n";
        for (int y = h; y--;) for (int x = 0; x < w; x++) f.write(reinterpret_cast<char*>(&px[size_t(y * w + x) * 4]), 3);
    };
    // Where the trips go: the third largest cluster, then a subdomain in it with much around it.
    const Spot& a = v.spot[v.by_cluster[2]];
    u32 near = v.by_cluster[2];
    for (u32 i : v.by_cluster) if (v.parent[i] == v.by_cluster[2]) { near = i; break; }
    auto at = [&](const Spot& s, double scale) { return Eye{(s.x - .5) / v.k, (s.y - .5) / v.k, scale * v.k, w, h}; };
    Eye mid = at(a, h * .42 / v.cluster[v.by_cluster[2]]), deep = at(v.spot[near], h * .4 / v.cluster[near]), close = deep;
    close.scale = 11 / v.unit() * v.k;
    auto between = [&](const Eye& p, const Eye& q, double t) { // zoom evenly, and move no faster on the screen when near
        Eye c = p;
        c.scale = p.scale * std::pow(q.scale / p.scale, t);
        double m = std::abs(q.scale / p.scale - 1) < .01 ? t : (1 / p.scale - 1 / c.scale) / (1 / p.scale - 1 / q.scale);
        c.x = p.x + (q.x - p.x) * m, c.y = p.y + (q.y - p.y) * m;
        return c;
    };
    auto pan = [&](Eye c, double t) { c.x += 1.5 * c.w / c.scale * (t - .5); return c; };

    if (shots.empty()) {
        std::printf("%-22s %8s %8s %8s %8s   %9s %9s %6s\n", "ms per frame", "median", "p99", "worst", "over 16.7", "nodes", "edges", "calls");
        auto run = [&](const char* name, double seconds, auto&& cam) {
            std::vector<double> ms;
            for (double t0 = clock_s(), t; (t = (clock_s() - t0) / seconds) < 1;) { // as a 60 Hz screen asks for them
                auto x = Clock::now();
                draw(cam(t));
                double d = since(x) * 1000;
                ms.push_back(d), r.tune(d, 16.7);
                if (d < 16.6) usleep(unsigned((16.6 - d) * 1000));
            }
            auto st = r.stats;
            double over = double(std::count_if(ms.begin(), ms.end(), [](double d) { return d > 16.7; })) / double(ms.size()) * 100;
            std::sort(ms.begin(), ms.end());
            std::printf("%-22s %8.2f %8.2f %8.2f %7.1f%%   %9llu %9llu %6llu   edges at %.1f of the screen, picked in %.1f ms\n", name, ms[ms.size() / 2], ms[ms.size() * 99 / 100], ms.back(), over,
                        (unsigned long long)st.spots, (unsigned long long)st.lines, (unsigned long long)st.calls, r.quality, double(r.head.ms));
        };
        for (int i = 0; i < 150; i++) { auto x = Clock::now(); draw(pan(all, .5 + i * .002)); r.tune(since(x) * 1000, 16.7); } // finds its quality
        run("everything", 3, [&](double) { return all; });
        run("fly to a cluster", 3, [&](double t) { return between(all, mid, t); });
        run("pan over it", 3, [&](double t) { return pan(mid, t); });
        run("fly to one host", 4, [&](double t) { return between(mid, close, t); });
        run("pan among hosts", 3, [&](double t) { return pan(deep, t); });
        run("fly all the way out", 4, [&](double t) { return between(close, all, t); });

    } else {
        r.quality = 3;
        shot("1-everything", all), shot("2-cluster", mid), shot("3-hosts", deep), shot("4-close", close);
        r.pick(deep.x, deep.y);
        shot("5-picked", deep);
    }
    return 0;
}

// ---- the window

// Another window, of one node. It ends with this one.
static void open_alone(const std::string& dir, u64 id) {
    char hex[17];
    std::snprintf(hex, sizeof hex, "%016llx", (unsigned long long)id);
    const pid_t us = getpid();
    if (fork()) return;
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() == us) execl("/proc/self/exe", "graph-view", dir.c_str(), "--only", hex, nullptr);
    _exit(1);
}

static int window(Source::Get get, const std::string& dir = "", u64 only = 0) {
    signal(SIGCHLD, SIG_IGN); // nobody waits for the other windows
    Display* x = XOpenDisplay(nullptr);
    if (!x) throw std::runtime_error("no X display");
    EGLDisplay d = eglGetDisplay(EGLNativeDisplayType(x));
    if (!eglInitialize(d, nullptr, nullptr)) throw std::runtime_error("no EGL");
    eglBindAPI(EGL_OPENGL_ES_API);
    EGLConfig cfg = config(d, EGL_WINDOW_BIT);
    EGLint id;
    eglGetConfigAttrib(d, cfg, EGL_NATIVE_VISUAL_ID, &id);
    XVisualInfo want{}, *vi;
    int n;
    want.visualid = VisualID(id);
    if (!(vi = XGetVisualInfo(x, VisualIDMask, &want, &n))) throw std::runtime_error("no visual");
    XSetWindowAttributes at{};
    at.colormap = XCreateColormap(x, DefaultRootWindow(x), vi->visual, AllocNone);
    at.event_mask = ExposureMask | KeyPressMask | KeyReleaseMask | ButtonPressMask | ButtonReleaseMask | PointerMotionMask | StructureNotifyMask;
    Window win = XCreateWindow(x, DefaultRootWindow(x), 0, 0, 1600, 950, 0, vi->depth, InputOutput, vi->visual, CWColormap | CWEventMask, &at);
    XStoreName(x, win, "OSM graph");
    Atom gone = XInternAtom(x, "WM_DELETE_WINDOW", False);
    const Atom clipboard = XInternAtom(x, "CLIPBOARD", False), targets = XInternAtom(x, "TARGETS", False), utf8 = XInternAtom(x, "UTF8_STRING", False);
    XSetErrorHandler([](Display*, XErrorEvent*) { return 0; }); // the one who pastes may be gone by now
    std::string clip;
    Time clicked = 0;
    XSetWMProtocols(x, win, &gone, 1);
    XMapWindow(x, win);
    EGLSurface s = eglCreateWindowSurface(d, cfg, EGLNativeWindowType(win), nullptr);
    if (!eglMakeCurrent(d, s, s, context(d, cfg))) throw std::runtime_error("the window takes no OpenGL ES");
    eglSwapInterval(d, 1);

    Source source(std::move(get));
    Renderer r(source);
    Desk desk(r);
    r.only = only;
    Time before = 0; // of the last press
    int at_x = 0, at_y = 0;
    Hand& hand = desk.hand;
    hand.size(1600, 950);
    double last = clock_s(), ms = 0;
    bool dirty = true;
    char down = 0; // the last of Desk::toggles, until it is let go
    XkbSetDetectableAutoRepeat(x, True, nullptr);
    auto copy = [&](Time at) { clip = r.name(), XSetSelectionOwner(x, clipboard, win, at), r.copied(clock_s()); };
    std::printf("%s\ndrag: a node, or the picture, wheel: zoom, click: a node and its links, double click: it alone in another window, right click: copy its name, and a menu, C: copy, /: find by name, 1 to 4: only findings, live hosts, what is in scope, what is new, W: color by work done, F: everything, M: animation off or on, G: 16-bit look or the usual one, Q: quit\n", reinterpret_cast<const char*>(glGetString(GL_RENDERER)));
    for (;;) {
        while (XPending(x)) {
            XEvent e;
            XNextEvent(x, &e);
            dirty = true;
            if (e.type == ClientMessage && Atom(e.xclient.data.l[0]) == gone) return 0;
            if (e.type == ConfigureNotify) hand.size(e.xconfigure.width, e.xconfigure.height);
            if (e.type == KeyPress) {
                KeySym k = XLookupKeysym(&e.xkey, 0);
                char typed[8];
                const int n = XLookupString(&e.xkey, typed, sizeof typed, nullptr, nullptr);
                const bool other = e.xkey.state & (ControlMask | Mod1Mask);
                if (!other && desk.typed(k == XK_Escape ? "Escape" : k == XK_Return || k == XK_KP_Enter ? "Enter" : k == XK_BackSpace ? "Backspace" : k == XK_Delete ? "Delete" : std::string_view(typed, size_t(n)))) continue;
                if (k == XK_Escape && !r.menu.empty()) { r.menu.clear(); continue; }
                if (k == XK_q || k == XK_Escape) return 0;
                if (k == XK_Delete) desk.key("");
                if (const char l = char(k); k >= XK_a && k <= XK_z && !(Desk::toggles(l) && std::exchange(down, l) == l)) desk.key({&l, 1});
                if (!other && n == 1 && typed[0] >= '1' && typed[0] <= '4' && std::exchange(down, typed[0]) != typed[0]) desk.key({typed, 1});
                if (k == XK_c && !r.name().empty()) copy(e.xkey.time);
            }
            if (e.type == KeyRelease) down = 0;
            if (e.type == SelectionRequest) { // somebody pastes what was copied here
                auto& q = e.xselectionrequest;
                XEvent a{};
                a.xselection = {SelectionNotify, 0, False, x, q.requestor, q.selection, q.target, q.property ? q.property : q.target, q.time};
                Atom can[] = {targets, utf8, XA_STRING};
                if (q.target == targets) XChangeProperty(x, q.requestor, a.xselection.property, XA_ATOM, 32, PropModeReplace, reinterpret_cast<u8*>(can), 3);
                else if (q.target == utf8 || q.target == XA_STRING) XChangeProperty(x, q.requestor, a.xselection.property, q.target, 8, PropModeReplace, reinterpret_cast<const u8*>(clip.data()), int(clip.size()));
                else a.xselection.property = 0;
                XSendEvent(x, q.requestor, False, 0, &a);
            }
            if (e.type == ButtonPress && e.xbutton.button == 1) {
                const auto& b = e.xbutton;
                if (b.time - before < 400 && std::abs(b.x - at_x) + std::abs(b.y - at_y) < 6 && r.menu.empty() && !dir.empty()) desk.twice(b.x, b.y), before = 0;
                else before = b.time, at_x = b.x, at_y = b.y, desk.left(b.x, b.y);
            }
            if (e.type == ButtonPress && (e.xbutton.button == 4 || e.xbutton.button == 5)) hand.zoom(e.xbutton.button == 4 ? 1.3 : 1 / 1.3, e.xbutton.x, e.xbutton.y, r.head);
            if (e.type == ButtonPress && e.xbutton.button == 3) clicked = e.xbutton.time, desk.right(e.xbutton.x, e.xbutton.y);
            if (e.type == ButtonRelease && e.xbutton.button == 1) desk.up(e.xbutton.x, e.xbutton.y);
            if (e.type == MotionNotify) desk.move(e.xmotion.x, e.xmotion.y);
        }
        double now = clock_s(), dt = std::min(.05, now - last);
        last = now;
        bool moving = hand.step(dt, r.head), fresh = desk.follow(now);
        if (r.to_copy()) copy(clicked);
        if (const u64 id = r.to_open()) open_alone(dir, id);
        if (!dirty && !moving && !fresh && !r.fading(now)) { // nothing changes: no work at all
            pollfd p{ConnectionNumber(x), POLLIN, 0};
            poll(&p, 1, r.waiting() ? 4 : r.live() && !r.still ? 15 : 250);
            continue;
        }
        dirty = false;
        glClear(GL_COLOR_BUFFER_BIT), glFinish(); // waits until the screen gives a picture back; that is not our time
        auto t = Clock::now();
        r.draw(hand.c, now, note_of(r, ms));
        glFinish();
        ms = since(t) * 1000;
        r.tune(ms, 16.7);
        eglSwapBuffers(d, s);
    }
}

int main(int argc, char** argv) try {
    u32 N = 1'000'000, E = 5'000'000;
    int w = 1920, h = 1080;
    bool pixel = false;
    std::string gpu, shots, dir;
    u64 only = 0;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        bool more = i + 1 < argc;
        if (a == "--16bit") pixel = true;
        else if (a == "--only" && more) only = std::strtoull(argv[++i], nullptr, 16);
        else if (a == "--bench" && more) gpu = argv[++i];
        else if (a == "--shots" && more) shots = argv[++i];
        else if (a == "--size" && more && std::sscanf(argv[i + 1], "%dx%d", &w, &h) == 2) i++;
        else if (access((a + "/sock").c_str(), F_OK) == 0) dir = a;
        else if (access(a.c_str(), F_OK) == 0) throw std::runtime_error("no engine runs on " + a + ": /graph in osm starts one");
        else if (std::sscanf(a.c_str(), "%u:%u", &N, &E) != 2 || N < 1000 || E < N) throw std::runtime_error("usage: graph-view DIR of a running engine [--only ID], or [NODES:EDGES] [--bench GPU [--size WxH] [--shots DIR]] [--16bit]");
    }
    if (!dir.empty()) return window(engine(dir), dir, only);
    auto t = Clock::now();
    Graph g;
    synthetic(g, N, E);
    std::printf("%u nodes, %u edges made in %.1f s\n", g.nodes(), g.edges(), since(t));
    t = Clock::now();
    View v;
    Layout l;
    l.update(g), v.build(l);
    std::printf("laid out in %.1f s\n", since(t));
    return gpu.empty() ? window(local(g, v, pixel)) : bench(g, v, gpu, w, h, shots, pixel);
} catch (const std::exception& e) {
    std::fprintf(stderr, "graph-view: %s\n", e.what());
    return 1;
}
