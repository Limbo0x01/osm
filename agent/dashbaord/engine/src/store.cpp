#include "store.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>

namespace {

struct LogHead { u32 magic, len; u64 check; };
constexpr u32 kLogMagic = 0x474c474f;

struct SnapHead {
    u64 magic;
    u32 version, columns;
    u64 log_at, meta_at, meta_len, meta_check;
    struct { u64 off, count, size; } col[40];
    u64 check; // of all before it
};
constexpr u64 kSnapMagic = 0x31504e5347534f, kSnapVersion = 1;

void sql_fail(sqlite3* db, const char* what) { throw std::runtime_error(std::string(what) + ": " + sqlite3_errmsg(db)); }
void exec(sqlite3* db, const char* sql) { if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr)) sql_fail(db, "meta.db"); }

const char* kStmts[] = {
    "BEGIN",
    "COMMIT",
    "UPDATE applied SET at = ?1",
    "INSERT INTO prop VALUES(?1,?2,?3,?4,?4,?5,?6) ON CONFLICT DO UPDATE SET first = min(first, ?4), last = max(last, ?4)",
    // A scan starts, then ends. The end may be all that is known of it.
    "INSERT INTO scan VALUES(?1,?2,?3,CASE ?4 WHEN 0 THEN NULL ELSE ?3 END,?4) ON CONFLICT DO UPDATE SET target = CASE ?2 WHEN '' THEN target ELSE ?2 END,"
    " started = min(started, ?3), ended = CASE ?4 WHEN 0 THEN NULL ELSE ?3 END, status = ?4",
    "INSERT INTO evidence VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
};
enum { Begin, Commit, Applied, PutProp, PutScan, PutEvidence };

void run(sqlite3* db, sqlite3_stmt* st, std::initializer_list<std::string_view> text, std::initializer_list<std::pair<int, u64>> nums) {
    int i = 0;
    for (auto t : text) if (++i; t.data()) sqlite3_bind_text(st, i, t.data(), int(t.size()), SQLITE_STATIC);
    for (auto [at, v] : nums) sqlite3_bind_int64(st, at, sqlite3_int64(v));
    int rc = sqlite3_step(st);
    sqlite3_reset(st);
    if (rc != SQLITE_DONE) sql_fail(db, "meta.db");
}

} // namespace

Store::Store(std::string dir, Options o) : dir_(std::move(dir)), opt_(o) {
    std::filesystem::create_directories(dir_);
    std::filesystem::permissions(dir_, std::filesystem::perms::owner_all); // recon of others' systems is nobody else's business
    lock_ = File(dir_ + "/lock", O_RDWR | O_CREAT);
    if (!lock_.lock()) throw std::runtime_error(dir_ + " is in use by another engine");
    log_ = File(dir_ + "/log", O_RDWR | O_CREAT);
    try {
        open_db();
        if (!load_snapshot()) graph_ = std::make_unique<Graph>();
        replay();
    } catch (...) {
        close_db();
        throw;
    }
    if (opt_.background) worker_ = std::thread([this] { work(); });
}

Store::~Store() {
    if (worker_.joinable()) {
        { std::lock_guard l(wake_mu_); stop_ = true; }
        wake_.notify_all();
        worker_.join();
        try {
            if (failed_.empty() && log_end_ != snap_at_) snapshot();
        } catch (const std::exception& e) { // the log has everything
            std::fprintf(stderr, "osm-graph: no snapshot at the end: %s\n", e.what());
        }
    }
    close_db();
}

void Store::open_db() {
    std::string path = dir_ + "/meta.db";
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, nullptr)) sql_fail(db_, "meta.db");
    // What a power cut takes from it comes back from the log.
    exec(db_, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
              "CREATE TABLE IF NOT EXISTS prop(node INTEGER, key TEXT, value TEXT, first INTEGER, last INTEGER, source TEXT, scan TEXT, PRIMARY KEY(node, key, value)) WITHOUT ROWID;"
              "CREATE TABLE IF NOT EXISTS scan(name TEXT PRIMARY KEY, target TEXT, started INTEGER, ended INTEGER, status INTEGER) WITHOUT ROWID;"
              "CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, kind TEXT, place TEXT, time INTEGER, source TEXT, scan TEXT) WITHOUT ROWID;"
              "CREATE TABLE IF NOT EXISTS applied(at INTEGER);"
              "INSERT INTO applied SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM applied)");
    for (auto s : kStmts) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v3(db_, s, -1, SQLITE_PREPARE_PERSISTENT, &st, nullptr)) sql_fail(db_, "meta.db");
        stmts_.push_back(st);
    }
    if (sqlite3_open_v2(path.c_str(), &read_db_, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, nullptr)) sql_fail(read_db_, "meta.db");
    sqlite3_busy_timeout(read_db_, 2000);
    sqlite3_busy_timeout(db_, 2000);
    rows("SELECT at FROM applied", {}, [&](auto& r) { db_at_ = std::stoull(r[0]); });
}

void Store::close_db() {
    for (auto s : stmts_) sqlite3_finalize(s);
    stmts_.clear();
    sqlite3_close(read_db_);
    sqlite3_close(db_);
    read_db_ = db_ = nullptr;
}

void Store::rows(const char* sql, const std::vector<std::string>& args, const std::function<void(const std::vector<std::string>&)>& f) const {
    std::lock_guard l(rows_mu_);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(read_db_, sql, -1, &st, nullptr)) sql_fail(read_db_, "meta.db");
    std::unique_ptr<sqlite3_stmt, int (*)(sqlite3_stmt*)> done(st, sqlite3_finalize);
    for (size_t i = 0; i < args.size(); i++) sqlite3_bind_text(st, int(i) + 1, args[i].data(), int(args[i].size()), SQLITE_STATIC);
    std::vector<std::string> row(size_t(sqlite3_column_count(st)));
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        for (size_t i = 0; i < row.size(); i++) {
            auto t = reinterpret_cast<const char*>(sqlite3_column_text(st, int(i)));
            row[i].assign(t ? t : "", size_t(sqlite3_column_bytes(st, int(i))));
        }
        f(row);
    }
    if (rc != SQLITE_DONE) sql_fail(read_db_, "meta.db");
}

// meta puts what doesn't belong in the graph's memory into meta.db, with the place in the log in the same transaction.
void Store::meta(const Frame& f, u64 end) {
    if (end <= db_at_) return;
    bool begun = false;
    for (u32 i = 0; i < f.head.records; i++) {
        const Rec& r = f.rec[i];
        if (r.op != Op::Prop && r.op != Op::Scan && r.op != Op::Evidence) continue;
        if (!begun) run(db_, stmts_[Begin], {}, {});
        begun = true;
        auto s = [&](u32 x) { return f.str[x].data() ? f.str[x] : std::string_view(""); };
        if (r.op == Op::Prop) {
            u64 id = graph_->id[graph_->find(graph_->types.find(f.str[r.a_type]), f.str[r.a])];
            run(db_, stmts_[PutProp], {{}, s(r.b), s(r.rel), {}, s(r.source), s(r.scan)}, {{1, id}, {4, r.time}});
        } else if (r.op == Op::Scan) {
            run(db_, stmts_[PutScan], {s(r.a), s(r.b)}, {{3, r.time}, {4, r.status}});
        } else {
            run(db_, stmts_[PutEvidence], {s(r.a), s(r.b), s(r.rel), {}, s(r.source), s(r.scan)}, {{4, r.time}});
        }
    }
    if (begun) {
        run(db_, stmts_[Applied], {}, {{1, end}});
        run(db_, stmts_[Commit], {}, {});
    }
    db_at_ = end;
}

u64 Store::ingest(const char* p, size_t n) {
    Frame f;
    if (n > kMaxFrame) throw BadFrame("the frame is too large");
    if (auto e = f.parse(p, n); !e.empty()) throw BadFrame(e);
    std::lock_guard l(ingest_);
    if (!failed_.empty()) throw std::runtime_error("the engine stopped taking events in, restart it: " + failed_);
    if (auto it = graph_->producers.find(f.head.producer); it != graph_->producers.end() && f.head.seq <= it->second) return log_end_;
    if (auto e = graph_->check(f); !e.empty()) throw BadFrame(e);
    LogHead h{kLogMagic, u32(n), hash64(p, n, log_end_)};
    if (opt_.keep) {
        log_.write(&h, sizeof h, log_end_);
        log_.write(p, n, log_end_ + sizeof h);
    }
    try {
        if (opt_.keep && opt_.sync) log_.sync();
        u64 end = log_end_ + sizeof h + n;
        {
            auto d = writing();
            graph_->apply(f);
        }
        log_end_ = end;
        meta(f, end);
    } catch (const std::exception& e) { // memory and disk no longer agree; reading the log again puts that right
        failed_ = e.what();
        throw;
    }
    return log_end_;
}

void Store::compact() {
    std::lock_guard l(upkeep_);
    compact_locked();
}

void Store::compact_locked() {
    u32 n, e;
    {
        auto d = reading();
        n = graph_->nodes(), e = graph_->edges();
        if (n == graph_->base.nodes && e == graph_->base.edges) return;
    }
    auto c = Graph::compact(*graph_, n, e);
    auto d = writing();
    graph_->adopt(std::move(c));
}

void Store::snapshot() {
    std::lock_guard l(upkeep_);
    compact_locked(); // most of the work, while events still come in
    std::lock_guard i(ingest_);
    if (!failed_.empty()) throw std::runtime_error(failed_);
    compact_locked();
    log_.sync(); // a snapshot must not know more than the log
    std::string tmp = dir_ + "/snapshot.tmp", meta = graph_->save_meta();
    {
        File out(tmp, O_RDWR | O_CREAT | O_TRUNC);
        SnapHead h{};
        h.magic = kSnapMagic, h.version = kSnapVersion, h.log_at = log_end_;
        h.meta_at = kAlign, h.meta_len = meta.size(), h.meta_check = hash64(meta, 0);
        out.write(meta.data(), meta.size(), h.meta_at);
        u64 at = h.meta_at + meta.size();
        graph_->save_columns([&](auto& c) {
            at = (at + kAlign - 1) / kAlign * kAlign;
            if (h.columns == std::size(h.col)) throw std::logic_error("SnapHead has too few columns");
            h.col[h.columns++] = {at, c.size(), sizeof c[0]};
            out.write(c.data(), c.size() * sizeof c[0], at);
            at += c.size() * sizeof c[0];
        });
        out.truncate((at + kAlign - 1) / kAlign * kAlign); // whole pages, or a mapping would end in the air
        h.check = hash64(&h, offsetof(SnapHead, check), 0);
        out.write(&h, sizeof h, 0);
        out.sync();
    }
    std::filesystem::rename(tmp, dir_ + "/snapshot");
    File(dir_, O_RDONLY | O_DIRECTORY).sync();
    run(db_, stmts_[Applied], {}, {{1, log_end_.load()}});
    db_at_ = log_end_;
    snap_at_ = log_end_.load();
}

bool Store::load_snapshot() {
    std::string path = dir_ + "/snapshot";
    if (!std::filesystem::exists(path)) return false;
    try {
        File in(path, O_RDONLY);
        SnapHead h;
        if (in.read(&h, sizeof h, 0) != sizeof h || h.magic != kSnapMagic || h.version != kSnapVersion || h.check != hash64(&h, offsetof(SnapHead, check), 0))
            throw std::runtime_error("the header is damaged or from another version");
        u64 size = in.size();
        if (h.meta_len > size) throw std::runtime_error("the file is cut off");
        std::string meta(h.meta_len, 0);
        if (in.read(meta.data(), meta.size(), h.meta_at) != meta.size() || hash64(meta, 0) != h.meta_check) throw std::runtime_error("the names are damaged");
        auto g = std::make_unique<Graph>();
        g->load_meta(meta);
        u32 i = 0;
        g->save_columns([&]<class T>(Column<T>& c) {
            auto col = i < h.columns ? h.col[i++] : throw std::runtime_error("a column is missing");
            if (col.size != sizeof(T) || col.count > size / sizeof(T) || col.off + col.count * sizeof(T) > size) throw std::runtime_error("a column does not fit");
            c = Column<T>(std::max(c.max(), size_t(col.count)));
            c.adopt(in.fd(), col.off, col.count);
        });
        g->loaded();
        if (h.log_at > log_.size()) throw std::runtime_error("the log is shorter than it says"); // then both are kept, see replay
        graph_ = std::move(g);
        log_end_ = h.log_at;
        snap_at_ = h.log_at;
        return true;
    } catch (const std::exception& e) {
        std::string aside = path + ".bad";
        std::filesystem::rename(path, aside);
        note_ += "the snapshot could not be used (" + std::string(e.what()) + "); it is kept as " + aside + " and the graph is built again from the log. ";
        return false;
    }
}

void Store::replay() {
    u64 at = std::min(log_end_.load(), db_at_), size = log_.size();
    std::vector<u64> buf;
    Frame f;
    while (at < size) {
        LogHead h{};
        std::string bad;
        if (log_.read(&h, sizeof h, at) != sizeof h || h.magic != kLogMagic || h.len > kMaxFrame || at + sizeof h + h.len > size) {
            bad = "is cut off";
        } else {
            buf.resize(h.len / 8 + 1);
            auto p = reinterpret_cast<const char*>(buf.data());
            log_.read(buf.data(), h.len, at + sizeof h);
            if (hash64(p, h.len, at) != h.check) bad = "is damaged";
            else if (bad = f.parse(p, h.len); bad.empty() && at >= log_end_) bad = graph_->check(f);
        }
        if (!bad.empty() && at < log_end_) { // the snapshot has this part; only meta.db can miss some of it
            note_ += "the log's entry at " + std::to_string(at) + " " + bad + "; the snapshot covers it, but some properties may be missing. ";
            at = log_end_;
            continue;
        }
        if (!bad.empty()) {
            // A crash while writing leaves one such entry, which was never acknowledged. Whatever it is: keep it aside.
            std::string aside = dir_ + "/log.bad-" + std::to_string(at);
            File out(aside, O_WRONLY | O_CREAT | O_TRUNC);
            std::vector<char> part(1 << 20);
            for (u64 i = at; i < size;) {
                size_t n = log_.read(part.data(), part.size(), i);
                if (!n) break;
                out.write(part.data(), n, i - at);
                i += n;
            }
            out.sync();
            log_.truncate(at);
            note_ += "the log's entry at " + std::to_string(at) + " " + bad + "; the last " + std::to_string(size - at) + " bytes are kept as " + aside + ". ";
            break;
        }
        u64 end = at + sizeof h + h.len;
        if (at >= log_end_) {
            graph_->apply(f);
            log_end_ = end;
        }
        meta(f, end);
        at = end;
    }
    db_at_ = std::min(db_at_, log_end_.load()); // more than the log only if the log lost its end
}

void Store::work() {
    std::unique_lock w(wake_mu_);
    auto wait = std::chrono::milliseconds(100);
    while (!wake_.wait_for(w, wait, [&] { return stop_; })) {
        w.unlock();
        wait = std::chrono::milliseconds(100);
        try {
            auto [delta, base] = read([](const Graph& g) { return std::pair{g.delta_edges(), g.base.edges}; });
            if (log_end_ - snap_at_ > opt_.snapshot_every) snapshot();
            else if (delta > std::max(65536u, base / 4)) compact();
        } catch (const std::exception& e) {
            std::fprintf(stderr, "osm-graph: upkeep failed, next try in a minute: %s\n", e.what());
            wait = std::chrono::minutes(1);
        }
        w.lock();
    }
}
