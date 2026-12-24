package main

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"osm/internal/term"
	"osm/internal/tools"
)

const liveTail = 5 // output lines shown under a running command (2 each when several run)

// liveRun: a jailed command running now. Its output streams in (from exec's copy goroutine); the spinner draws
// its header, its time so far and the last lines, until it ends and its tool view is printed instead.
type liveRun struct {
	c          *chat
	tool, args string
	start      time.Time
	tail       []string // the last finished lines
	part       []byte   // the line being written (a progress bar rewrites it with \r)
}

// startLive is the engine's Cfg.Live: run_shell, http_request and nuclei show while they run.
func (c *chat) startLive(call tools.Call) io.WriteCloser {
	if !slices.Contains([]string{"run_shell", "http_request", "nuclei"}, call.Name) {
		return nil
	}
	l := &liveRun{c: c, tool: call.Name, args: call.Args, start: time.Now()}
	c.mu.Lock()
	c.live = append(c.live, l)
	c.mu.Unlock()
	return l
}

// Write keeps the tail; it never fails (a failed write would cut the command's output).
func (l *liveRun) Write(p []byte) (int, error) {
	l.c.mu.Lock()
	defer l.c.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		line, rest, nl := bytes.Cut(p, []byte("\n"))
		l.part = append(l.part, line...)
		if !nl {
			if len(l.part) > 4096 { // one endless line: keep its end
				l.part = l.part[len(l.part)-4096:]
			}
			break
		}
		l.tail = append(l.tail, onScreen(l.part))
		if len(l.tail) > liveTail {
			l.tail = l.tail[len(l.tail)-liveTail:]
		}
		l.part, p = l.part[:0], rest
	}
	return n, nil
}

// Close: the command ended; its tool view comes next.
func (l *liveRun) Close() error {
	l.c.mu.Lock()
	defer l.c.mu.Unlock()
	if i := slices.Index(l.c.live, l); i >= 0 {
		l.c.live = slices.Delete(l.c.live, i, i+1)
	}
	return nil
}

// onScreen: what a terminal would show of a line: after its last \r (progress bars redraw in place).
func onScreen(b []byte) string {
	s := strings.TrimRight(string(b), "\r")
	if i := strings.LastIndexByte(s, '\r'); i >= 0 {
		s = s[i+1:]
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// liveLines draws the running commands: "● Bash(cmd)  12s" and the output's last lines. Caller holds c.mu.
func (c *chat) liveLines(w int) []string {
	s, n := c.scr, liveTail
	if len(c.live) > 1 {
		n = 2
	}
	var out []string
	for i, l := range c.live {
		if i == 3 {
			out = append(out, s.Style(term.Dim, fmt.Sprintf("  … %d more running", len(c.live)-3)))
			break
		}
		clock, name := "  "+took(time.Since(l.start)), toolName(l.tool)
		dot := map[bool]string{true: "●", false: " "}[time.Since(l.start).Milliseconds()/600%2 == 0] // blinks: it runs
		head := s.Style(term.Yellow, dot) + s.Style(term.Bold, " "+name) + "("
		if cmd := shellCmd(l.tool, l.args); cmd != nil {
			more := map[bool]string{true: "  … +" + nLines(len(cmd)-1) + ")", false: ")"}[len(cmd) > 1]
			head += s.Code(term.NewHighlighter("sh"), cmd[0], w-3-term.StrWidth(name+more+clock)) + s.Style(term.Dim, more)
		} else {
			head += s.Style(term.Plain, term.Cut(toolInput(l.tool, l.args), w-4-term.StrWidth(name+clock))) + ")"
		}
		out = append(out, head+s.Style(term.Dim, clock))
		tail := l.tail
		if p := onScreen(l.part); p != "" {
			tail = append(slices.Clip(tail), p)
		}
		for i, t := range tail[max(0, len(tail)-n):] {
			out = append(out, s.Style(term.Dim, map[bool]string{true: "  ⎿  ", false: "     "}[i == 0]+term.Cut(t, w-5)))
		}
	}
	return out
}
