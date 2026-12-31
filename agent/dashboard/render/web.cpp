// The browser's side: canvas, mouse and keys. web.sh builds it to graph.js and graph.wasm.
#include <emscripten/html5.h>

#include "hand.hpp"

static Source source;
static Renderer* r;
static Desk* desk;
static bool dirty = true, asked = false;
static double last, ms;

EM_JS(void, copy_text, (const char* s), { navigator.clipboard.writeText(UTF8ToString(s)).then(() => _graph_copied(), () => {}); });

// The new tab shows one node: the same page, with the node's ID after the #.
EM_JS(int, open_alone, (const char* id), { return window.open(location.pathname + "#" + UTF8ToString(id), "_blank") ? 1 : 0; });
EM_JS(int, asked_for, (int half), { return /^#[0-9a-f]{16}$/.test(location.hash) ? parseInt(location.hash.substr(1 + 8 * half, 8), 16) | 0 : 0; });
EM_JS(void, name_tab, (const char* s), { document.title = s ? UTF8ToString(s) + " - OSM graph" : "OSM graph"; });

static bool frame(double, void*) {
    asked = false;
    double now = emscripten_get_now() / 1000, dt = std::min(.05, now - last);
    last = now;
    Hand& hand = desk->hand;
    bool moving = hand.step(dt, r->head);
    bool fresh = desk->follow(now);
    if (r->to_copy()) copy_text(r->name().c_str());
    if (const u64 id = r->to_open()) { // the browser allows it for some seconds after a click
        char hex[17];
        std::snprintf(hex, sizeof hex, "%016llx", (unsigned long long)id);
        if (!open_alone(hex)) r->blocked(now);
    }
    static u64 named = 0;
    if (r->only != named && (!r->only || r->head.picked == r->only)) named = r->only, name_tab(named ? r->name().c_str() : nullptr);
    if (dirty || moving || fresh || r->fading(now)) {
        dirty = false;
        auto t = emscripten_get_now();
        r->draw(hand.c, now, note_of(*r, ms));
        u32 px;
        glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, &px); // waits for the GPU: the only way in every browser to learn what a frame costs
        ms = emscripten_get_now() - t;
        r->tune(ms, 16.7);
    }
    if (dirty || moving || fresh || (r->live() && !r->still) || r->fading(now)) graph_wake(); // a hidden tab gets no frames, so it rests
    return false;
}

extern "C" {
EMSCRIPTEN_KEEPALIVE void graph_wake() { if (!asked) asked = true, emscripten_request_animation_frame(frame, nullptr); }
EMSCRIPTEN_KEEPALIVE void graph_copied() { r->copied(emscripten_get_now() / 1000), dirty = true, graph_wake(); }
EMSCRIPTEN_KEEPALIVE void graph_got(Source* s, const char* p, int n) { s->got(p, n), graph_wake(); }
}

// The browser draws the letters, at just the size they will have.
EM_JS(void, draw_letters, (double ui, int w, int h, void* to, float* advance), {
    const c = document.createElement("canvas");
    c.width = w * 16, c.height = h * 6;
    const x = c.getContext("2d", {willReadFrequently: true});
    x.fillStyle = "#fff", x.textBaseline = "alphabetic";
    x.font = 13 * ui + "px 'DejaVu Sans', Verdana, system-ui, sans-serif";
    for (let i = 0; i < 96; i++) {
        const l = i % 16 * w, t = (i >> 4) * h, s = String.fromCharCode(32 + i);
        if (i == 95) x.fillRect(l, t, w, h);
        else x.fillText(s, l + Math.round(ui), t + Math.round(13 * ui));
        HEAPF32[(advance >> 2) + i] = i == 95 ? w : x.measureText(s).width;
    }
    const d = x.getImageData(0, 0, c.width, c.height).data;
    for (let i = 0; i < d.length / 4; i++) HEAPU8[to + i] = d[4 * i + 3];
});

static double ratio = 0;
static void touched() { dirty = true, graph_wake(); }
static bool resized(int, const EmscriptenUiEvent*, void*) {
    // One pixel of ours is one of the screen, at any zoom of the browser and on any screen.
    Hand& hand = desk->hand;
    double w, h, now = emscripten_get_device_pixel_ratio();
    emscripten_get_element_css_size("#c", &w, &h);
    hand.size(int(std::lround(w * now)), int(std::lround(h * now)));
    emscripten_set_canvas_element_size("#c", hand.c.w, hand.c.h);
    if (now != ratio) {
        if (ratio) hand.rescale(now / ratio);
        ratio = now;
        const int lw = int(std::ceil(16 * now)), lh = int(std::ceil(18 * now));
        std::vector<u8> px(size_t(lw * 16) * size_t(lh * 6));
        float advance[96];
        draw_letters(now, lw, lh, px.data(), advance);
        r->letters(false, now, lw, lh, lw * 16, lh * 6, px.data(), advance);
        r->pixel_letters(now);
    }
    touched();
    return true;
}
static bool mouse(int type, const EmscriptenMouseEvent* e, void*) {
    double x = e->clientX * ratio, y = e->clientY * ratio;
    if (type == EMSCRIPTEN_EVENT_MOUSEDOWN && e->button == 0) desk->left(x, y);
    else if (type == EMSCRIPTEN_EVENT_MOUSEDOWN && e->button == 2) desk->right(x, y);
    else if (type == EMSCRIPTEN_EVENT_MOUSEMOVE) {
        const int was = r->at_item;
        if (!e->buttons) desk->lost();
        desk->move(x, y);
        if (!e->buttons && r->at_item == was) return false;
    }
    else if (type == EMSCRIPTEN_EVENT_MOUSEUP && e->button == 0) desk->up(x, y);
    touched();
    return true;
}
static bool twice(int, const EmscriptenMouseEvent* e, void*) {
    if (e->button == 0 && r->item(e->clientX * ratio, e->clientY * ratio) < 0) desk->twice(e->clientX * ratio, e->clientY * ratio), touched();
    return true;
}
static bool wheel(int, const EmscriptenWheelEvent* e, void*) {
    double d = e->deltaY * (e->deltaMode == DOM_DELTA_PIXEL ? 1 : e->deltaMode == DOM_DELTA_LINE ? 33 : 400);
    Hand& hand = desk->hand;
    hand.zoom(std::exp(-std::clamp(d, -300., 300.) * .0026), e->mouse.clientX * ratio, e->mouse.clientY * ratio, r->head, ratio), touched();
    return true;
}
static bool key(int, const EmscriptenKeyboardEvent* e, void*) {
    Hand& hand = desk->hand;
    std::string k = e->key;
    if (!e->ctrlKey && !e->metaKey && !e->altKey && desk->typed(k)) { touched(); return true; }
    if (k.size() == 1 && k[0] >= 'A' && k[0] <= 'Z') k[0] = char(k[0] + 32);
    if (k == "z" && (e->ctrlKey || e->metaKey) && !e->altKey) { desk->key(k), touched(); return true; }
    if ((k == "c" || k == "C") && !e->altKey && !e->shiftKey && !r->name().empty()) { copy_text(r->name().c_str()); return true; } // also Ctrl+C
    if (e->ctrlKey || e->metaKey || e->altKey) return false;
    if (e->repeat && k.size() == 1 && Desk::toggles(k[0])) return true;
    double x = hand.c.w / 2., y = hand.c.h / 2.;
    if (k == "Escape") r->menu.clear();
    else if (k == "Delete" ? desk->key("") : k.size() == 1 && desk->key(k)) {}
    else if (k == "+" || k == "=") hand.zoom(1.3, x, y, r->head, ratio);
    else if (k == "-") hand.zoom(1 / 1.3, x, y, r->head, ratio);
    else if (k == "ArrowLeft") hand.push(-1, 0);
    else if (k == "ArrowRight") hand.push(1, 0);
    else if (k == "ArrowUp") hand.push(0, -1);
    else if (k == "ArrowDown") hand.push(0, 1);
    else return false;
    touched();
    return true;
}

int main() {
    EmscriptenWebGLContextAttributes a;
    emscripten_webgl_init_context_attributes(&a);
    a.majorVersion = 2, a.alpha = a.depth = a.antialias = false;
    auto gl = emscripten_webgl_create_context("#c", &a);
    if (gl <= 0) { EM_ASM({ document.body.textContent = "This browser has no WebGL2."; }); return 1; }
    emscripten_webgl_make_context_current(gl);
    r = new Renderer(source);
    desk = new Desk(*r);
    r->only = u64(u32(asked_for(0))) << 32 | u32(asked_for(1));
    r->still = r->calm = EM_ASM_INT({ return matchMedia("(prefers-reduced-motion: reduce)").matches; });
    last = emscripten_get_now() / 1000;
    resized(0, nullptr, nullptr);
    emscripten_set_resize_callback(EMSCRIPTEN_EVENT_TARGET_WINDOW, nullptr, false, resized);
    emscripten_set_mousedown_callback("#c", nullptr, false, mouse);
    EM_ASM({ document.getElementById("c").oncontextmenu = () => false; }); // a right click copies
    emscripten_set_mousemove_callback(EMSCRIPTEN_EVENT_TARGET_WINDOW, nullptr, false, mouse);
    emscripten_set_mouseup_callback(EMSCRIPTEN_EVENT_TARGET_WINDOW, nullptr, false, mouse);
    emscripten_set_dblclick_callback("#c", nullptr, false, twice);
    emscripten_set_wheel_callback("#c", nullptr, false, wheel);
    emscripten_set_keydown_callback(EMSCRIPTEN_EVENT_TARGET_WINDOW, nullptr, false, key);
    emscripten_set_interval([](void*) { graph_wake(); }, 250, nullptr); // has the graph changed? A hidden tab gets no frame, so it doesn't ask
}
