// Renderer draws scenes with OpenGL ES 3.0 and nothing newer: that runs on ten-year-old integrated graphics, and it is
// what a browser offers as WebGL2. It asks for the next scene when the camera leaves the one it has.
#pragma once
#include <GLES3/gl3.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <stdexcept>
#include <string_view>
#include <vector>

#include "font.h"
#include "source.hpp"

struct Eye { // the middle in the layout's units, and pixels per unit
    double x = 0, y = 0, scale = 0;
    int w = 1, h = 1;
};

class Renderer {
public:
    explicit Renderer(Source& s) : source_(s) {
        bg_ = program("out vec2 p; void main(){ p=vec2((gl_VertexID<<1)&2,gl_VertexID&2); gl_Position=vec4(p*2.-1.,0,1); }",
                      "in vec2 p; out vec4 o; float n(vec2 q){return fract(sin(dot(q,vec2(12.9898,78.233)))*43758.5453);}"
                      "void main(){ float d=length(p-vec2(.5,.55)); vec3 c=mix(vec3(.047,.063,.106),vec3(.012,.016,.031),smoothstep(0.,.8,d)); o=vec4(c+(n(gl_FragCoord.xy)-.5)/255.,1); }");
        // A point: a disc with a clean edge, and a soft glow around it once it is large enough to have one.
        spot_ = program("layout(location=0) in vec3 a; layout(location=1) in vec4 c; uniform vec4 cam; uniform vec4 opt; out vec4 k; flat out float r;"
                        "void main(){ gl_Position=vec4(a.xy*cam.xy+cam.zw,0,1); r=clamp(a.z*opt.x,opt.z,opt.w); float s=r<3.?r+.5:r*2.; r/=s; gl_PointSize=2.*s; k=vec4(c.rgb,c.a*opt.y); }",
                        "in vec4 k; flat in float r; out vec4 o; void main(){ float d=length(gl_PointCoord*2.-1.); if(d>1.) discard;"
                        "float w=fwidth(d); float core=1.-smoothstep(r-w,r+w,d); float g=1.-d; float glow=r<.6?g*g*.42:0.;"
                        "vec3 c=k.rgb*(r<.6?1.12-.35*d/r:1.); o=vec4((c*core+k.rgb*glow*(1.-core))*k.a,core*k.a); }");
        line_ = program("layout(location=0) in vec4 e; layout(location=1) in vec4 c0; layout(location=2) in vec4 c1; uniform vec4 cam; uniform vec4 opt; out vec4 k; out float d;"
                        "void main(){ vec2 a=e.xy*cam.xy+cam.zw,b=e.zw*cam.xy+cam.zw; vec2 t=(b-a)*opt.xy; float l=max(length(t),1e-4); vec2 n=vec2(-t.y,t.x)/l;"
                        "float s=float(gl_VertexID&1)*2.-1.; bool f=gl_VertexID<2; d=s*opt.z; gl_Position=vec4((f?a:b)+n*d/opt.xy,0,1); k=f?c0:c1; k.a*=opt.w; }",
                        "in vec4 k; in float d; uniform vec4 opt; out vec4 o; void main(){ float a=k.a*clamp(opt.z-abs(d),0.,1.); o=vec4(k.rgb*a,a*.6); }");
        text_ = program("layout(location=0) in vec4 a; layout(location=1) in vec4 c; layout(location=2) in vec2 z; uniform vec4 opt; uniform sampler2D f; out vec2 t; out vec4 k;"
                        "void main(){ vec2 q=vec2(gl_VertexID&1,gl_VertexID>>1); vec2 p=(a.xy+q*z)/opt.xy*2.-1.; gl_Position=vec4(p.x,-p.y,0,1); t=(a.zw+q*min(z,opt.zw))/vec2(textureSize(f,0)); k=c; }",
                        "uniform sampler2D f; in vec2 t; in vec4 k; out vec4 o; void main(){ float a=texture(f,t).r*k.a; o=vec4(k.rgb*a,a); }");
        // What the agent works on: a warm glow that beats like a heart, and rings that run out from it. at: middle and
        // size in the screen's units, opt: how large the node is in that square, seconds, 1 = hold still.
        beat_ = program("uniform vec4 at; out vec2 q; void main(){ q=vec2(gl_VertexID&1,gl_VertexID>>1)*2.-1.; gl_Position=vec4(at.xy+q*at.zw,0,1); }",
                        "in vec2 q; uniform vec4 opt; out vec4 o; float ring(float d,float t){ return smoothstep(.035,0.,abs(d-mix(opt.x,.96,t)))*(1.-t)*(1.-t); }"
                        "void main(){ float d=length(q); if(d>1.) discard; float t=opt.y*1.1, b=fract(t); float h=opt.z>0.?.5:exp(-b*7.)+.7*exp(-fract(b-.22)*7.);"
                        "float g=max(0.,1.-d/(opt.x+.16+.2*h)); float a=g*g*(.35+.55*h); a+=opt.z>0.?smoothstep(.05,0.,abs(d-.6))*.8:ring(d,fract(t*.5))+ring(d,fract(t*.5+.5));"
                        "a=min(a,1.); o=vec4(vec3(1.,.76,.28)*a,a*.7); }");
        glGenVertexArrays(1, &vao_);
        glBindVertexArray(vao_);
        glGenBuffers(1, &text_buf_), glGenBuffers(1, &links_);
        for (auto& x : shown_) glGenBuffers(1, &x.spots), glGenBuffers(1, &x.lines);
        glGenTextures(1, &font_);
        glBindTexture(GL_TEXTURE_2D, font_);
        for (auto p : {GL_TEXTURE_MIN_FILTER, GL_TEXTURE_MAG_FILTER}) glTexParameteri(GL_TEXTURE_2D, p, GL_NEAREST);
        float advance[96];
        std::copy(kAdvance, kAdvance + 96, advance);
        letters(1, 16, 18, 256, 128, kFont, advance);
    }

    // letters sets how many pixels of the screen one unit of text and lines has, and letters drawn for just that: w x h
    // pixels each, 16 in a row, from the space on; the last is a full block. So they are never stretched.
    void letters(double ui, int w, int h, int across, int down, const void* px, const float* advance) {
        ui_ = float(ui), lw_ = float(w), lh_ = float(h);
        for (int i = 0; i < 96; i++) advance_[i] = advance[i] / ui_;
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
        glBindTexture(GL_TEXTURE_2D, font_);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_R8, across, down, 0, GL_RED, GL_UNSIGNED_BYTE, px);
    }
    float ui() const { return ui_; }

    // The part of the screen's pixels that edges may fill, once over = 1. tune sets it from what a frame took.
    double quality = 1.2;
    void tune(double frame_ms, double goal_ms) {
        load_ += (frame_ms / goal_ms - load_) * .08;
        if (frame_ms > goal_ms * .9) quality = std::max(.15, quality * .8); // at once: a late frame is seen, fewer faint edges are not
        else if (load_ > .8) quality = std::max(.15, quality * .97);
        else if (load_ < .45) quality = std::min(4., quality * 1.01);
        coarse_ = quality < (coarse_ ? .5 : .2); // then nodes merge into spots twice as wide, too
    }

    SceneHead head{}; // of the newest scene
    bool lost = false; // the engine does not answer
    struct { u64 spots, lines, calls; } stats{};

    void pick(double x, double y, bool copy = false) { wish_ = kPick, px_ = x, py_ = y, copy_ = copy, menu.clear(), held_ = false; } // the node there, or none
    // hit: a node is drawn at this very pixel of the screen, or its middle is 4 away. Which one, the engine knows.
    bool hit(const Eye& c, double x, double y) const {
        const Eye& at = shown_[cur_].at;
        const double k = c.scale / at.scale, sx = (x - c.w / 2.) / k + (c.x - at.x) * at.scale, sy = (y - c.h / 2.) / k + (c.y - at.y) * at.scale;
        return std::any_of(near_.begin(), near_.end(), [&](const Spot& s) { return std::hypot(s.x - sx, s.y - sy) * k < std::clamp(s.r * k, std::max(least(), 4. * ui_), 30. * ui_); });
    }
    // grab takes the node at a place, drag moves it as the pointer goes. The engine moves it, so every viewer sees it.
    void grab(double x, double y) { pick(x, y), gx_ = x, gy_ = y, grabbing_ = first_ = true, want_ = false; }
    void drag(double x, double y) { tx_ = x, ty_ = y, want_ = true; }
    void act(u32 what) { wish_ = what, px_ = py_ = 0, copy_ = false, want_ = held_ = false, menu.clear(), fly_ = what & (kFocus | kShow | kOnly) ? kToAll : what & kNext ? kToPicked : kStay; }
    enum Fly { kStay, kToAll, kToFound, kToPicked };
    Fly to_fly() { return std::exchange(arrived_, kStay); } // what there is to look at now is elsewhere

    std::string find;    // the nodes whose names hold this are shown, among the others
    bool typing = false; // the keys go there

    // The menu of the picked node, or of none: open while it has items. A place on it is in pixels of the screen.
    struct Item { const char *text, *key; u32 what; };
    std::vector<Item> menu;
    int item(double x, double y) const {
        const double i = (y / ui_ - menu_y_ - 5) / kRow;
        return x / ui_ >= menu_x_ && x / ui_ < menu_x_ + kMenu && i >= 0 && i < double(menu.size()) ? int(i) : -1;
    }
    int at_item = -1; // under the pointer
    double menu_at_x = 0, menu_at_y = 0; // where it opens when no node is picked
    bool to_copy() { return std::exchange(found_, false); } // the node picked to be copied is known now: copy name()

    // follow takes a finished scene in, and asks for another if this one no longer does. It returns whether there is
    // something new to draw. Without a reason of its own it asks four times a second whether the graph has changed.
    bool follow(const Eye& c, double now) {
        bool fresh = false;
        if (auto s = source_.take()) {
            busy_ = false, heard_ = now;
            bool was = std::exchange(lost, !take(*s, now, fresh));
            if (lost) coarse_asked_ = !coarse_; // whatever was asked, ask again
            fresh |= was != lost;
            const bool right = std::exchange(copying_, false) && !lost;
            found_ = right && head.picked;
            if (right) {
                menu.clear();
                for (auto& j : kJobs) if (head.can & j.what) menu.push_back({j.text, j.key, j.what});
                if (head.picked && !head.focus) menu.push_back({"Focus: only this", "S", kFocus});
                if (head.picked) menu.push_back({"Hide", "H", kHide}), menu.push_back({"Delete", "Del", kDelete});
                if (head.hidden || head.focus) menu.push_back({"Show all", "A", kShow});
                if (!head.picked) {
                    for (auto& f : kFilters) menu.push_back({f.menu, f.key, f.what});
                    menu.push_back({"Color by work done", "W", kWork});
                }
                menu.push_back({"Undo", "Z", kUndo});
                if (!calm) menu.push_back({still ? "Animation on" : "Animation off", "M", kStill});
                at_item = -1;
            }
            if (std::exchange(picking_, false) && grabbing_) { // now it is known what was grabbed
                grabbing_ = false, held_ = !lost && head.picked;
                ox_ = head.x + head.picked_x / head.scale - gx_, oy_ = head.y + head.picked_y / head.scale - gy_;
            }
            arrived_ = lost ? kStay : flying_;
            flying_ = kStay;
            if (arrived_ == kToFound && !head.found) arrived_ = kStay;
        }
        if (busy_ || (lost && now - heard_ < 1)) return fresh;
        if (want_ && held_ && !wish_) wish_ = kMove | (std::exchange(first_, false) ? u32(kFirst) : 0u), px_ = tx_ + ox_, py_ = ty_ + oy_, want_ = false;
        const Eye& a = asked_;
        bool far = a.w != c.w || a.h != c.h || std::abs(std::log(a.scale / c.scale)) > .14 || std::abs(a.x - c.x) * c.scale > c.w * .12 || std::abs(a.y - c.y) * c.scale > c.h * .12;
        double px = quality * std::min(double(c.w) * c.h, std::max(3e5, std::pow(c.scale * head.extent * 2, 2) * .8)); // of the graph's own area, if that is smaller
        bool other = far || !since_ || px < asked_px_ * .7 || px > asked_px_ * 1.6 || coarse_ != coarse_asked_ || wish_ || find != asked_find_;
        if (!other && now - heard_ < .25) return fresh;
        Ask q{c.x, c.y, c.scale, px, px_, py_, head.picked, head.version, c.w, c.h, wish_ | (coarse_ ? u32(kCoarse) : 0u) | (other ? 0u : u32(kIfNew)), u32(ui_ * 100 + .5f)};
        picking_ = wish_ & kPick, moving_ = wish_ & kMove, flying_ = std::exchange(fly_, kStay);
        if (find != asked_find_ && !flying_ && !find.empty()) flying_ = kToFound;
        if (wish_ & kAnyJob) say("it is on osm's input line", now + 5);
        asked_ = c, asked_px_ = px, coarse_asked_ = coarse_, wish_ = 0, busy_ = true, copying_ = std::exchange(copy_, false), asked_find_ = find;
        source_.ask(std::string(reinterpret_cast<const char*>(&q), sizeof q) + find);
        return fresh;
    }
    // name is the picked node's, whole: what a copy gives. "" without one.
    std::string name() const { return head.picked && !words_.empty() ? text_of_.substr(0, words_[0].len) : ""; }
    bool live() const { return !beats_.empty() && !lost; }
    bool still = false; // nothing moves by itself: for slow computers, and for those who don't like it
    bool calm = false;  // the browser says so: always still
    void copied(double now) { say("copied", now + 1.5); }
    bool waiting() const { return busy_; }
    // fading: the picture changes by itself. A beat needs 30 pictures a second, or 10 without a GPU.
    bool fading(double now) const {
        if (still) return now >= until_ && drawn_ < until_; // once, to take what was said away
        return now - since_ < .2 || now < until_ + .1 || (live() && !still && now - drawn_ > (coarse_ ? .1 : .03));
    }

    void draw(const Eye& c, double now, const std::string& note = "") {
        stats = {}, drawn_ = now;
        glViewport(0, 0, c.w, c.h);
        glDisable(GL_BLEND);
        if (coarse_) { // without a GPU every shaded pixel counts: a plain background
            glClearColor(.03f, .04f, .068f, 1), glClear(GL_COLOR_BUFFER_BIT);
        } else {
            glUseProgram(bg_);
            for (u32 i = 0; i < 3; i++) glDisableVertexAttribArray(i);
            glDrawArrays(GL_TRIANGLES, 0, 3);
        }
        glEnable(GL_BLEND);
        glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);

        const Shown &s = shown_[cur_], &old = shown_[!cur_];
        float fade = still ? 1 : std::clamp(float((now - since_) / .18), 0.f, 1.f), dim = head.picked ? .35f : 1.f;
        if (fade < 1) lines(c, old.at, old.lines, old.nlines, (1 - fade) * dim);
        lines(c, s.at, s.lines, s.nlines, fade * dim);
        lines(c, s.at, links_, head.links, 1);

        if (s.nspots) {
            glUseProgram(spot_);
            camera(spot_, c, s.at);
            glUniform4f(glGetUniformLocation(spot_, "opt"), float(c.scale / s.at.scale), head.picked ? .6f : 1.f, float(least()), 30 * ui_);
            glBindBuffer(GL_ARRAY_BUFFER, s.spots);
            attrib(0, 3, GL_FLOAT, sizeof(Spot), 0, 0), attrib(1, 4, GL_UNSIGNED_BYTE, sizeof(Spot), 12, 0);
            glDrawArrays(GL_POINTS, 0, GLsizei(s.nspots));
            stats.spots = s.nspots, stats.calls++;
        }
        if (live()) {
            glUseProgram(beat_);
            for (u32 i = 0; i < 3; i++) glDisableVertexAttribArray(i);
            for (auto& b : beats_) {
                const double k = c.scale / s.at.scale, r = std::clamp(b.r * k, 3. * ui_, 30. * ui_), R = r + 60 * ui_;
                glUniform4f(glGetUniformLocation(beat_, "at"), float((b.x * k + (s.at.x - c.x) * c.scale) * 2 / c.w), float((b.y * k + (s.at.y - c.y) * c.scale) * -2 / c.h), float(2 * R / c.w), float(2 * R / c.h));
                glUniform4f(glGetUniformLocation(beat_, "opt"), float(r / R), float(std::fmod(now, 1000.)), still, 0);
                glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
                stats.calls++;
            }
        }
        words(c, s.at, note, now < until_ ? said_ : "C copies the name");
    }

    struct Filter { const char *menu, *key, *none; u32 what; };
    static constexpr Filter kFilters[] = {{"Only findings", "1", "no findings yet", kFindings}, {"Only live hosts", "2", "no host is known to be live", kAlive},
                                          {"Only in scope", "3", "nothing here is in the scope", kScoped}, {"Only new", "4", "nothing is new", kNews}};

private:
    struct Glyph { float x, y, u, v; u32 color; float w, h; };
    struct Shown { Eye at; GLuint spots, lines; u32 nspots, nlines; };
    Source& source_;
    GLuint bg_, spot_, line_, text_, beat_, vao_ = 0, font_ = 0, text_buf_ = 0, links_ = 0;
    Shown shown_[2] = {}; // the scene, and the one before, which fades out
    int cur_ = 0;
    bool coarse_ = false, coarse_asked_ = false, busy_ = false, copy_ = false, copying_ = false, found_ = false;
    u32 wish_ = 0;
    std::string asked_find_;
    const char* said_ = ""; // beside the picked node, until then
    void say(const char* s, double until) { said_ = s, until_ = until; }
    double px_ = 0, py_ = 0, since_ = 0, heard_ = 0, until_ = -9, drawn_ = 0, load_ = .5, asked_px_ = 0;
    Eye asked_;
    std::vector<Word> words_;
    std::vector<Spot> beats_, near_; // near_: what is drawn, if it is few enough to grab one
    double gx_ = 0, gy_ = 0, tx_ = 0, ty_ = 0, ox_ = 0, oy_ = 0; // where it was grabbed, where it shall go, and the node's place from the pointer
    bool grabbing_ = false, held_ = false, want_ = false, first_ = false, picking_ = false, moving_ = false;
    Fly fly_ = kStay, flying_ = kStay, arrived_ = kStay;
    static constexpr float kMenu = 216, kRow = 24;
    float menu_x_ = 0, menu_y_ = 0;
    std::string text_of_;
    std::vector<Glyph> glyphs_;
    float ui_ = 1, lw_ = 16, lh_ = 18, advance_[96] = {};

    // least is the smallest radius that a node is drawn with, in pixels. Among few nodes, none is a mere speck.
    double least() const { return std::max(.75, std::clamp(2.6 - shown_[cur_].nspots / 2000., .75, 2.6) * ui_); }

    // take shows a scene. It returns false if s is none.
    bool take(const std::string& s, double now, bool& fresh) {
        SceneHead h;
        if (s.size() < sizeof h) return false;
        std::memcpy(&h, s.data(), sizeof h);
        u64 all = sizeof h + (u64(h.spots) + h.live) * sizeof(Spot) + (u64(h.lines) + h.links) * sizeof(Line) + u64(h.words) * sizeof(Word) + h.text;
        if (h.magic != kSceneMagic || all != s.size()) return false;
        if (h.same) return true;
        fresh = true, head = h, still = calm || h.still, since_ = moving_ ? now - .2 : now, cur_ = !cur_; // what is dragged doesn't fade in
        Shown& n = shown_[cur_];
        n.at = {h.x, h.y, h.scale, 1, 1}, n.nspots = h.spots, n.nlines = h.lines;
        const char* p = s.data() + sizeof h;
        auto fill = [&](GLuint b, size_t bytes) {
            glBindBuffer(GL_ARRAY_BUFFER, b);
            glBufferData(GL_ARRAY_BUFFER, GLsizeiptr(bytes), p, GL_STREAM_DRAW);
            p += bytes;
        };
        fill(n.spots, h.spots * sizeof(Spot)), fill(n.lines, h.lines * sizeof(Line)), fill(links_, h.links * sizeof(Line));
        near_.clear();
        if (h.rings > h.spots) return false;
        if (const u32 n = h.spots - h.rings; n && n <= 5000) near_.resize(n), std::memcpy(near_.data(), s.data() + sizeof h + h.rings * sizeof(Spot), n * sizeof(Spot));
        beats_.resize(h.live);
        if (h.live) std::memcpy(beats_.data(), p, h.live * sizeof(Spot));
        p += h.live * sizeof(Spot);
        words_.resize(h.words);
        if (h.words) std::memcpy(words_.data(), p, h.words * sizeof(Word));
        text_of_.assign(p + h.words * sizeof(Word), h.text);
        return true;
    }

    static GLuint program(const char* vs, const char* fs) {
        GLuint p = glCreateProgram();
        for (auto [kind, src] : {std::pair{GL_VERTEX_SHADER, vs}, {GL_FRAGMENT_SHADER, fs}}) {
            std::string s = std::string("#version 300 es\nprecision highp float;\n") + src;
            const char* q = s.c_str();
            GLuint h = glCreateShader(GLenum(kind));
            glShaderSource(h, 1, &q, nullptr);
            glCompileShader(h);
            glAttachShader(p, h);
            GLint ok;
            char log[2000] = "";
            glGetShaderiv(h, GL_COMPILE_STATUS, &ok);
            if (!ok) { glGetShaderInfoLog(h, sizeof log, nullptr, log); throw std::runtime_error(std::string("shader: ") + log); }
            glDeleteShader(h);
        }
        glLinkProgram(p);
        GLint ok;
        glGetProgramiv(p, GL_LINK_STATUS, &ok);
        if (!ok) throw std::runtime_error("the shaders do not link");
        return p;
    }
    static void attrib(GLuint i, int n, GLenum t, int stride, size_t off, GLuint per) {
        glEnableVertexAttribArray(i);
        glVertexAttribPointer(i, n, t, t == GL_UNSIGNED_BYTE, stride, reinterpret_cast<void*>(off));
        glVertexAttribDivisor(i, per);
    }
    // From pixels of the scene's view to where they are on the screen now.
    static void camera(GLuint p, const Eye& c, const Eye& at) {
        double k = c.scale / at.scale;
        glUniform4f(glGetUniformLocation(p, "cam"), float(2 * k / c.w), float(-2 * k / c.h), float((at.x - c.x) * c.scale * 2 / c.w), float((at.y - c.y) * c.scale * -2 / c.h));
    }
    void lines(const Eye& c, const Eye& at, GLuint buf, u32 n, float alpha) {
        if (!n) return;
        glUseProgram(line_);
        camera(line_, c, at);
        glUniform4f(glGetUniformLocation(line_, "opt"), float(c.w) / 2, float(c.h) / 2, ui_ + .5f, alpha);
        glBindBuffer(GL_ARRAY_BUFFER, buf);
        attrib(0, 4, GL_FLOAT, sizeof(Line), 0, 1), attrib(1, 4, GL_UNSIGNED_BYTE, sizeof(Line), 16, 1), attrib(2, 4, GL_UNSIGNED_BYTE, sizeof(Line), 20, 1);
        glDrawArraysInstanced(GL_TRIANGLE_STRIP, 0, 4, GLsizei(n));
        stats.lines += n, stats.calls++;
    }

    float write(float x, float y, std::string_view s, u32 color, size_t most = 48) {
        size_t n = 0;
        for (unsigned char ch : s) {
            if (n++ == most) { x = write(x, y, "...", color); break; }
            u32 i = ch >= 32 && ch < 127 ? ch - 32 : '?' - 32;
            glyphs_.push_back({std::round(x * ui_), std::round(y * ui_), float(i % 16) * lw_, float(i / 16) * lh_, color, lw_, lh_});
            x += advance_[i];
        }
        return x;
    }
    float width(std::string_view s) const { float w = 0; for (unsigned char c : s) w += advance_[c >= 32 && c < 127 ? c - 32 : '?' - 32]; return w; }
    void box(float x, float y, float w, float h, u32 color) { glyphs_.push_back({x * ui_, y * ui_, 15 * lw_, 5 * lh_, color, w * ui_, h * ui_}); } // the full block

    void words(const Eye& eye, const Eye& at, const std::string& note, const char* hint) { // counts in units of ui_ pixels
        glyphs_.clear();
        const Eye c{eye.x, eye.y, eye.scale / ui_, int(float(eye.w) / ui_), int(float(eye.h) / ui_)};
        const double k = c.scale / at.scale, ox = (at.x - c.x) * c.scale + c.w / 2., oy = (at.y - c.y) * c.scale + c.h / 2.;
        std::string_view rest = text_of_, about[4];
        size_t i = 0, n = 0;
        const size_t first = head.picked ? 4 : 0;
        std::vector<std::string_view> news;
        for (auto& l : words_) {
            auto s = rest.substr(0, l.len);
            rest.remove_prefix(s.size());
            const size_t at_word = n++;
            if (at_word < first) { about[i++] = s; continue; }
            if (at_word < first + head.news) { news.push_back(s); continue; }
            const bool at_work = at_word < first + head.news + head.live;
            float w = width(s), lx = float(l.x * k + ox) - w / 2, ly = float(l.y * k + oy) + std::clamp(float(l.r * k), 1.f, 30.f) + 4;
            if (lx > float(c.w) || lx + w < 0 || ly > float(c.h) || ly < -18) continue;
            if (!l.dim) write(lx + 1, ly + 1, s, 0xd0080402);
            write(lx, ly, s, at_work ? 0xff8fdcff : l.dim ? 0x90a09488 : head.picked && !head.found ? 0x70f0e8e2 : 0xf0f0e8e2);
        }
        const float tall = menu.empty() ? 0 : float(menu.size()) * kRow + 10;
        menu_x_ = std::clamp(float(menu_at_x) / ui_, 4.f, std::max(4.f, float(c.w) - kMenu - 4)), menu_y_ = std::clamp(float(menu_at_y) / ui_, 4.f, std::max(4.f, float(c.h) - tall - 44));
        if (head.picked) {
            float x = float(head.picked_x * k + ox), y = float(head.picked_y * k + oy);
            float w = std::max({std::min(width(about[0]), 340.f), width(about[1]), width(about[2]), width(about[3]), width(hint)}) + 34, th = about[3].empty() ? 89.f : 108.f, bx = std::min(x + 22, float(c.w) - w - 8), by = std::clamp(y - 34, 8.f, std::max(8.f, float(c.h) - 48 - th - tall));
            menu_x_ = std::min(bx, std::max(4.f, float(c.w) - kMenu - 4)), menu_y_ = by + th + 2;
            if (by + th + tall + 46 > float(c.h)) menu_x_ = bx + w + kMenu + 6 < float(c.w) ? bx + w + 2 : std::max(4.f, bx - kMenu - 2), menu_y_ = std::max(4.f, float(c.h) - 44 - tall); // beside it
            box(bx, by, w, th, 0xf0241a12), box(bx, by, 3, th, head.picked_color | 0xff000000);
            write(bx + 14, by + 7, about[0], 0xffffffff), write(bx + 14, by + 26, about[1], 0xffc8b8a8), write(bx + 14, by + 45, about[2], 0xffc8b8a8), write(bx + 14, by + 64, about[3], 0xff8fdcff, 90), write(bx + 14, by + th - 25, hint, hint == said_ ? 0xffffffff : 0xff908478);
        }
        if (!menu.empty()) {
            box(menu_x_, menu_y_, kMenu, tall, 0xf8302418);
            for (size_t i = 0; i < menu.size(); i++) {
                const float y = menu_y_ + 5 + float(i) * kRow;
                if (int(i) == at_item) box(menu_x_, y, kMenu, kRow, 0xff5a4632);
                write(menu_x_ + 14, y + 4, menu[i].text, menu[i].what == kDelete ? 0xff8090ff : menu[i].what & (head.how | kAnyJob) ? 0xff8fdcff : 0xfff0e8e2);
                write(menu_x_ + kMenu - 14 - width(menu[i].key), y + 4, menu[i].key, 0xff908478);
            }
        }
        if (!news.empty()) { // what the agent does, the newest at the bottom
            const float w = std::min(float(c.w) - 24, 620.f);
            box(12, 12, w, float(news.size()) * 18 + 34, 0xd8181008), box(12, 12, 3, float(news.size()) * 18 + 34, live() ? 0xff47c2ff : 0xff908478);
            write(26, 18, live() ? "agent at work" : "agent, last calls", live() ? 0xff8fdcff : 0xffc8b8a8);
            for (size_t k = 0; k < news.size(); k++) {
                size_t fit = 0;
                for (float x = 0; fit < news[k].size() && (x += width(news[k].substr(fit, 1))) < w - 44;) fit++;
                write(26, 38 + float(k) * 18, news[k], k + 1 == news.size() ? 0xfff0e8e2 : 0xffa89888, fit);
            }
        }
        if (menu.empty() && (typing || !find.empty())) {
            const std::string left = "/ " + find + (typing ? "_" : ""), right = find.empty() ? "part of a name" : asked_find_ != find || (busy_ && flying_) ? "..." : !head.found ? "no match" :
                std::to_string(head.found) + (head.found >= 100000 ? "+" : "") + (head.found == 1 ? " match" : " matches") + (typing ? "   Enter: the first" : "   N: the next   Esc: done");
            const float w = std::max(300.f, width(left) + width(right) + 52), x = std::max(4.f, (float(c.w) - w) / 2);
            box(x, float(c.h) - 78, w, 30, 0xf8302418), box(x, float(c.h) - 78, 3, 30, 0xffffffff);
            write(x + 14, float(c.h) - 72, left, 0xffffffff, 70), write(x + w - 14 - width(right), float(c.h) - 72, right, 0xffc8b8a8);
        }
        if (!note.empty()) {
            using Legend = std::vector<std::pair<const char*, u32>>;
            static const Legend work = {{"untouched", 0x60a5fa}, {"looked at", 0xfacc15}, {"tested, nothing proven", 0x22c55e}, {"has a finding", 0xff3b5c}, {"not theirs", 0x4a5262}};
            static const Legend kinds = {{"domain", 0x22d3ee}, {"subdomain", 0x2dd4bf}, {"address", 0x3b82f6}, {"port, service", 0xa855f7}, {"url, endpoint", 0x6d83b8}, {"technology", 0x94a3b8}, {"finding", 0xff3b5c}, {"not theirs", 0x4a5262}};
            float x = 16, y = float(c.h) - 32;
            box(0, y - 8, float(c.w), 40, 0xb0120c08);
            for (auto& [n, k] : head.how & kWork ? work : kinds) box(x, y + 5, 9, 9, (k >> 16 | (k & 0xff00) | (k & 255) << 16 | 0xff000000)), x = write(x + 15, y, n, 0xffc8b8a8) + 18;
            float nx = float(c.w) - width(note) - 16;
            write(nx, nx > x ? y : 12, note, 0xffc8b8a8, 200); // at the top if the bottom is full
        }
        if (glyphs_.empty()) return;
        glUseProgram(text_);
        glUniform4f(glGetUniformLocation(text_, "opt"), float(eye.w), float(eye.h), lw_, lh_);
        glBindBuffer(GL_ARRAY_BUFFER, text_buf_);
        glBufferData(GL_ARRAY_BUFFER, GLsizeiptr(glyphs_.size() * sizeof(Glyph)), glyphs_.data(), GL_STREAM_DRAW);
        attrib(0, 4, GL_FLOAT, sizeof(Glyph), 0, 1), attrib(1, 4, GL_UNSIGNED_BYTE, sizeof(Glyph), 16, 1), attrib(2, 2, GL_FLOAT, sizeof(Glyph), 20, 1);
        glDrawArraysInstanced(GL_TRIANGLE_STRIP, 0, 4, GLsizei(glyphs_.size()));
        stats.calls++;
    }
};
