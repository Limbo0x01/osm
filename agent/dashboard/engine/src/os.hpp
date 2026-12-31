// What the engine needs from the operating system: reserved memory that grows in place, and durable files.
// POSIX only so far. The interface follows what VirtualAlloc and MapViewOfFile can do too, so a Windows port stays here.
#pragma once
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#if defined(_WIN32)
#error "os.hpp has no Windows implementation yet"
#endif
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "the files and frames are little endian");

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;

[[noreturn]] inline void os_fail(const std::string& what) { throw std::runtime_error(what + ": " + std::strerror(errno)); }

constexpr size_t kAlign = 65536; // of file sections: at least a page everywhere

// Column is an array that never moves: its address range is reserved once and gets memory as it grows, so growing copies
// nothing and readers' pointers stay good. A file section can be mapped under its start, copy-on-write.
template <class T>
class Column {
public:
    explicit Column(size_t max = 0) : max_(max) {
        if (!max) return;
        reserved_ = (max * sizeof(T) + kAlign - 1) / kAlign * kAlign;
        void* p = mmap(nullptr, reserved_, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) os_fail("reserve memory");
        p_ = static_cast<T*>(p);
    }
    ~Column() { if (p_) munmap(p_, reserved_); }
    Column(Column&& o) noexcept { swap(o); }
    Column& operator=(Column&& o) noexcept { swap(o); return *this; }
    void swap(Column& o) noexcept {
        std::swap(p_, o.p_); std::swap(n_, o.n_); std::swap(max_, o.max_);
        std::swap(reserved_, o.reserved_); std::swap(committed_, o.committed_);
    }

    T& operator[](size_t i) { return p_[i]; }
    const T& operator[](size_t i) const { return p_[i]; }
    T* data() { return p_; }
    const T* data() const { return p_; }
    size_t size() const { return n_; }
    size_t max() const { return max_; }

    // New elements are zero.
    void resize(size_t n) {
        if (n > max_) throw std::length_error("graph column is full");
        size_t need = n * sizeof(T);
        if (need > committed_) {
            size_t to = std::min(reserved_, (std::max(need, committed_ + std::min(committed_, size_t(64) << 20)) + kAlign - 1) / kAlign * kAlign);
            char* at = reinterpret_cast<char*>(p_) + committed_;
            if (mprotect(at, to - committed_, PROT_READ | PROT_WRITE)) os_fail("commit memory");
#ifdef MADV_HUGEPAGE
            if (to >= size_t(32) << 20) madvise(at, to - committed_, MADV_HUGEPAGE); // fewer TLB misses; only a hint
#endif
            committed_ = to;
        }
        n_ = n;
    }
    void push(const T& v) { resize(n_ + 1); p_[n_ - 1] = v; }

    // Map n elements at off of fd as the start of an empty column. Writes stay private to this process.
    void adopt(int fd, size_t off, size_t n) {
        if (n > max_ || n_) throw std::length_error("bad column in the snapshot");
        if (!n) return;
        size_t len = (n * sizeof(T) + kAlign - 1) / kAlign * kAlign;
        if (mmap(p_, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, off_t(off)) == MAP_FAILED) os_fail("map the snapshot");
        n_ = n;
        committed_ = len;
    }
    // Give the memory of the elements before n back; they read as zero from now on.
    void forget(size_t n) {
        size_t len = n * sizeof(T) / kAlign * kAlign;
        if (len) madvise(p_, len, MADV_DONTNEED);
    }

private:
    T* p_ = nullptr;
    size_t n_ = 0, max_ = 0, reserved_ = 0, committed_ = 0;
};

class File {
public:
    File() = default;
    File(const std::string& path, int flags) : fd_(::open(path.c_str(), flags | O_CLOEXEC, 0600)), path_(path) {
        if (fd_ < 0) os_fail(path);
    }
    ~File() { if (fd_ >= 0) ::close(fd_); }
    File(File&& o) noexcept { *this = std::move(o); }
    File& operator=(File&& o) noexcept { std::swap(fd_, o.fd_); std::swap(path_, o.path_); return *this; }

    int fd() const { return fd_; }
    u64 size() const {
        struct stat st;
        if (fstat(fd_, &st)) os_fail(path_);
        return u64(st.st_size);
    }
    void write(const void* data, size_t n, u64 off) const {
        auto p = static_cast<const char*>(data);
        while (n) {
            ssize_t k = pwrite(fd_, p, std::min(n, size_t(1) << 30), off_t(off));
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) os_fail("write " + path_);
            p += k; n -= size_t(k); off += u64(k);
        }
    }
    // Returns less than n only at the end of the file.
    size_t read(void* data, size_t n, u64 off) const {
        size_t got = 0;
        while (got < n) {
            ssize_t k = pread(fd_, static_cast<char*>(data) + got, n - got, off_t(off + got));
            if (k < 0 && errno == EINTR) continue;
            if (k < 0) os_fail("read " + path_);
            if (!k) break;
            got += size_t(k);
        }
        return got;
    }
    void sync() const { if (fsync(fd_)) os_fail("sync " + path_); }
    void truncate(u64 n) const { if (ftruncate(fd_, off_t(n))) os_fail("truncate " + path_); }
    bool lock() const { return !flock(fd_, LOCK_EX | LOCK_NB); }

private:
    int fd_ = -1;
    std::string path_;
};

inline u64 mum(u64 a, u64 b) {
    __extension__ using u128 = unsigned __int128;
    u128 r = u128(a) * b;
    return u64(r) ^ u64(r >> 64);
}

// A wyhash-style hash. IDs on disk and in clients depend on it: it must never change.
inline u64 hash64(const void* data, size_t n, u64 seed) {
    constexpr u64 K0 = 0xa0761d6478bd642full, K1 = 0xe7037ed1a0b428dbull;
    auto p = static_cast<const u8*>(data);
    auto r8 = [](const u8* q) { u64 v; std::memcpy(&v, q, 8); return v; };
    auto r4 = [](const u8* q) { u32 v; std::memcpy(&v, q, 4); return u64(v); };
    seed ^= K0;
    u64 a = 0, b = 0;
    size_t i = n;
    for (; i > 16; i -= 16, p += 16) seed = mum(r8(p) ^ K1, r8(p + 8) ^ seed);
    if (i >= 8) a = r8(p), b = r8(p + i - 8);
    else if (i >= 4) a = r4(p), b = r4(p + i - 4);
    else if (i) a = u64(p[0]) << 16 | u64(p[i >> 1]) << 8 | p[i - 1];
    return mum(K1 ^ n, mum(a ^ K1, b ^ seed));
}
inline u64 hash64(std::string_view s, u64 seed) { return hash64(s.data(), s.size(), seed); }
