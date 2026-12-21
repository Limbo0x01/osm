# Clipboard: left click selects, right click copies

Status: **reworked 2026-12-21 (after v0.2.22), needs a check on the user's GNOME Terminal.**
The chat is full-screen now (alternate screen), so mouse rows map exactly. A drag highlights
characters (not whole lines). A right click copies them; with nothing highlighted, it copies the
line under the mouse. The status line says where the copy went (`✓ copied 14 chars to xclip`),
and the text is also in `~/.osm/clipboard.txt`. Root cause found on the way: the decoder took SGR
button 1 (middle) as the right button; right is 2, so a real right click never copied. The
sections below are the old notes (`histIdx`/`replay` no longer exist).

Old status: known issue, parked 2026-12-21 (v0.2.20). Highlight works, copy lands in
tmux/pty tests, but on the user's real terminal the string still doesn't come out.

## What works today (v0.2.20)

- Left click/drag: reverse-video highlight in `Screen.replay`, display-row mapping
  (`histIdx`), no copying on press/motion/release.
- Right click: `Screen.Yank` hits three destinations, all best effort:
  1. OSC 52 (`\x1b]52;c;<b64>\x1b\\`) to the terminal.
  2. `tmux load-buffer -` when `$TMUX` is set.
  3. System clipboard via first tool on `PATH`: `wl-copy`, `xclip -selection clipboard`,
     `xsel --clipboard --input`, `pbcopy`, `clip.exe`.
- Dim `copied N lines: ...` hint after each right click.
- Verified live (tmux + pty): tmux buffer, `wl-copy` shim, OSC 52 payload all correct.

## What the user sees (2026-12-21)

Highlight shows, right click, string does not come out. No error surfaced anywhere —
everything in `Yank` is best effort and failures are swallowed. First job of the next
pass: stop swallowing, find which destination actually dies on their box.

## Hypotheses, in order

1. **tmux eats the right click.** `mouse on` forwards to the app only when mouse mode
   is up; tmux 3.4's default `MouseDown3Pane` → `display-menu` binding fires if it
   thinks the pane app has no mouse mode. Verify: `tmux list-keys -T mouse | grep Down3`,
   and whether `OSM_DEBUG` (add it back to `rightClick`) prints on a real right click.
   If the binding wins, fix is `unbind -T mouse MouseDown3Pane` in the user's
   `~/.tmux.conf`, or fall back to Alt+Enter / Ctrl+Shift+K as the copy key.
2. **OSC 52 dies at the outer terminal.** Inside tmux, OSC 52 only reaches the system
   clipboard when `set-clipboard` is on **and** the outer terminal (kitty/alacritty/
   gnome/VTE) accepts it. xterm needs `-xkb` quirks, `screen`/`rxvt` often don't.
   `tmux show-options -g set-clipboard`. If off, the tmux buffer still works — the
   user just pastes with Shift+V inside tmux, not Ctrl+Shift+V outside.
3. **No clipboard tool on PATH.** Wayland without `wl-copy` (wl-clipboard not
   installed), X11 without `xclip`/`xsel`, WSL without `clip.exe` → `copySystem`
   finds nothing and silently does nothing. `which wl-copy xclip xsel pbcopy clip.exe`.
   Fix: install one, or ship a `clipboard` command that reports which tool won.
4. **Selection empty at right-click time.** Right click with no prior left click
   selects + copies the clicked line — but if the user drags then scrolls, `off`
   moved and `histIdx` may land one line off (wrapped lines). Verify with the hint:
   it prints the first line copied, so a mismatch is visible.
5. **OSC 52 terminator.** ST (`\x1b\\`) vs BEL (`\x07`): some old terminals only
   accept BEL. Cheap fix: try ST, and if the terminal is xterm, BEL.

## Plan

1. **Diagnose first (30 min, no code):** run the checks above on the user's box,
   capture one right click with `script -f` / pty dump, confirm which of the three
   destinations fails. Record the terminal, tmux version, `set-clipboard`, `which`
   output in this doc.
2. **Surface failures:** `Yank` returns a small result struct (osc52, tmux, system:
   tool + err). Right-click hint prints what landed: `copied 3 lines (tmux) — OSC 52
   rejected, no wl-copy on PATH`. Kill the silent swallowing.
3. **Fix the winner:** whichever destination is broken gets fixed in place
   (tmux binding, `set-clipboard`, tool install, or BEL fallback). If the user is
   tmux-only, accept tmux buffer as source of truth and document Shift+V.
4. **Keyboard fallback:** bind `Ctrl+Shift+K` (or `Ctrl+Y`) = copy current selection,
   so copy never depends on mouse plumbing. Reuse `rightClick` with the last row.
5. **Acceptance:** on the user's real setup, left-drag 3 lines → right click → paste
   in the outer terminal and in tmux; hint says all three destinations; no code in
   `Screen` changed behaviour for `YankOSC` (drags stay OSC 52 only).

## Code

- `internal/term/screen.go` — `Yank`, `YankOSC`, `yankLocked`, `copySystem`.
- `cmd/osm/chat.go` — `clickView` / `dragTo` (highlight), `rightClick` (copy + hint),
  RClick wiring in `prompt()` and `wait()`.
- `internal/term/keys.go` — SGR `b&3==1` press decodes to `RClick`.
