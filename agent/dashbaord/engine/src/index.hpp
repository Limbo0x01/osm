// HashIndex finds a row number by the hash of its key. It grows a few slots per insert, so no insert ever waits for a
// rehash of millions. Rows are never deleted.
#pragma once
#include "os.hpp"

constexpr u32 kNone = 0xffffffffu;

class HashIndex {
public:
    struct Table {
        Column<u8> tags;   // 0 = empty; else 8 bits of the hash, which spare most looks at the row
        Column<u32> rows;
        u64 used = 0;
        Table() = default;
        explicit Table(size_t cap) : tags(cap), rows(cap) { tags.resize(cap); rows.resize(cap); }
    };
    Table cur{1024}, old;
    u64 moved = 0; // slots of old that are in cur

    // eq(row) says whether the row has the key that was hashed.
    template <class Eq>
    u32 find(u64 h, Eq&& eq) const {
        u32 r = look(cur, h, eq);
        return r == kNone && old.tags.size() ? look(old, h, eq) : r;
    }
    void prefetch(u64 h) const {
        size_t i = h & (cur.tags.size() - 1);
        __builtin_prefetch(&cur.tags[i]);
        __builtin_prefetch(&cur.rows[i]);
    }
    // guess is find without the look at the row: a hint, wrong once in a while.
    u32 guess(u64 h) const { return find(h, [](u32) { return true; }); }
    // The key must not be in the index. hash_of(row) gives the hash of an earlier row.
    template <class HashOf>
    void insert(u64 h, u32 row, HashOf&& hash_of) {
        if (cur.used * 4 >= cur.tags.size() * 3) { // old is empty by now: it moves 16 slots per insert
            old = Table();
            std::swap(old, cur);
            cur = Table(old.tags.size() * 2);
            moved = 0;
        }
        put(cur, h, row);
        for (int i = 0; i < 16 && old.tags.size(); i++) {
            if (old.tags[moved]) put(cur, hash_of(old.rows[moved]), old.rows[moved]);
            if (++moved == old.tags.size()) old = Table(), moved = 0;
        }
    }

private:
    static u8 tag(u64 h) { return u8(h >> 56) | 1; }
    template <class Eq>
    static u32 look(const Table& t, u64 h, Eq&& eq) {
        size_t mask = t.tags.size() - 1;
        for (size_t i = h & mask; t.tags[i]; i = (i + 1) & mask)
            if (t.tags[i] == tag(h) && eq(t.rows[i])) return t.rows[i];
        return kNone;
    }
    static void put(Table& t, u64 h, u32 row) {
        size_t mask = t.tags.size() - 1, i = h & mask;
        while (t.tags[i]) i = (i + 1) & mask;
        t.tags[i] = tag(h);
        t.rows[i] = row;
        t.used++;
    }
};
