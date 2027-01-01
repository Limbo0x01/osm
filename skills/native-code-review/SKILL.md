---
name: native-code-review
description: "Read C, C++ and Rust code for memory bugs: lengths, integer wraps, lifetimes, unsafe blocks. Use when given a parser, driver, library or unsafe Rust to review, before or instead of fuzzing."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Reading C, C++ and Rust for memory bugs

Take one parser at a time, with the worst input it accepts. A dangerous function is a place to look, not a finding: what matters is whether the numbers can be wrong.

1. What comes from outside? Files, packets, messages, environment, arguments of a setuid program. List each length, count, offset and type field that is read from there.
2. Follow each to its use: memcpy, malloc, array index, pointer arithmetic, loop end. For each use work out the largest and smallest value it can have there.
   grep -rnE '\b(memcpy|memmove|strcpy|strcat|sprintf|alloca|malloc|realloc|recv|read)\s*\(' src
3. The usual slips
   - n * size or a + b wraps before malloc; a - b with b > a becomes huge; int, then size_t: -1 passes "if (len < MAX)".
   - cut to a smaller type: a uint16_t total of 32-bit parts. Check and use look at different variables, or the value is read twice from shared memory.
   - off by one: <= at the end, no place for the final 0, strncpy without it, snprintf's return used as a length.
   - a length checked against the packet's own field instead of what really arrived.
   - freed on an error path, used after it; a pointer kept while realloc or a container moved the data; callbacks that free.
   - uninitialised struct sent out: a leak of memory.
   - a union or cast by a type field the sender sets.
4. C++: iterators after an insert, string_view or span of a temporary, [] without a check, exceptions in the middle of a change.
5. Rust: only unsafe can break memory, but safe code can feed it. grep -rn 'unsafe' --include='*.rs' . : from_raw_parts, set_len, get_unchecked, transmute, assume_init, unsafe impl Send or Sync. Can a safe pub fn be called so that the
   unsafe part is wrong? "as" cuts silently, and release builds wrap unless overflow-checks = true. Panics matter only where they stop a service.
6. Is the place reachable with this value? Look for the checks in all callers, not only in the one you came from.

Prove it: a small program or test that calls the function with that input, built with -fsanitize=address,undefined (Rust: cargo +nightly miri test). The report's stack and the input are the proof. Then a fuzzer on the same entry (fuzzing).

Say: what is overwritten or read, how much of it the attacker controls, and which protections are in the program (checksec). Without control it is a crash: say that.
Do not report: strcpy of a constant, missing flags alone, sanitizer noise in tests, a caller that breaks the documented rules with no way from outside.
