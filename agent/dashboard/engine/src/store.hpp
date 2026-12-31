// Store keeps a Graph in a directory and lets threads share it.
//
//   log       every accepted frame, in order. The truth: everything else can be built from it
//   snapshot  the graph's columns as of a place in the log. Mapped at start, then only the rest of the log is read
//   meta.db   SQLite: properties, scans, evidence index
//   lock      held while an engine runs
//
// A frame is on disk before it is applied, and applied before it is acknowledged.
#pragma once
#include <atomic>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <thread>

#include "graph.hpp"

struct sqlite3;
struct sqlite3_stmt;

// The producer sent something wrong: sending it again can't help.
struct BadFrame : std::runtime_error { using std::runtime_error::runtime_error; };

class Store {
public:
    struct Options {
        bool sync = true;       // each frame survives a power cut, not only a crash
        bool background = true; // compact and snapshot by itself
        u64 snapshot_every = 256u << 20; // bytes of log
        bool keep = true;       // false: nothing is written, the graph ends with the engine
    };
    explicit Store(std::string dir) : Store(std::move(dir), Options()) {}
    Store(std::string dir, Options o);
    ~Store();
    Store(const Store&) = delete;

    // ingest takes a payload in (aligned to 8) and returns the length of the log. A frame that was there before is fine.
    u64 ingest(const char* p, size_t n);
    void compact();
    void snapshot();

    template <class F>
    auto read(F&& f) const {
        auto l = reading();
        return f(static_cast<const Graph&>(*graph_));
    }
    // rows runs a query on meta.db. Each row comes as text; NULL is "".
    void rows(const char* sql, const std::vector<std::string>& args, const std::function<void(const std::vector<std::string>&)>& f) const;
    u64 log_size() const { return log_end_; }
    const std::string& note() const { return note_; } // what recovery had to repair

private:
    std::string dir_, note_, failed_;
    Options opt_;
    File lock_, log_;
    std::atomic<u64> log_end_ = 0, snap_at_ = 0;
    std::unique_ptr<Graph> graph_;

    // Taken in this order. A snapshot holds back writers but not readers.
    std::mutex upkeep_, ingest_;
    mutable std::shared_mutex data_;
    mutable std::mutex turn_; // whoever wants data_ queues here first, or a stream of readers would starve the writer
    mutable std::mutex rows_mu_;

    sqlite3 *db_ = nullptr, *read_db_ = nullptr;
    std::vector<sqlite3_stmt*> stmts_;
    u64 db_at_ = 0; // the place in the log up to which meta.db knows it

    std::thread worker_;
    std::condition_variable wake_;
    std::mutex wake_mu_;
    bool stop_ = false;

    std::shared_lock<std::shared_mutex> reading() const { std::lock_guard t(turn_); return std::shared_lock(data_); }
    std::unique_lock<std::shared_mutex> writing() { std::lock_guard t(turn_); return std::unique_lock(data_); }
    void open_db();
    void close_db();
    void meta(const Frame& f, u64 end);
    bool load_snapshot();
    void replay();
    void compact_locked();
    void work();
};
