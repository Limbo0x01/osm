package tools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Background jobs: long commands (scans, brute force, a server) in the same jail, scope check and /mode question
// as run_shell, without its per-command timeout. They end with the conversation (StopJobs) or at jobCap.

const jobCap = 2 * time.Hour

type job struct {
	id           int
	command, log string
	start        time.Time
	cancel       context.CancelFunc
	done         chan struct{} // closed when it ends; exit and took are set before
	exit         int
	took         time.Duration
	stopped      atomic.Bool
	capd         bool
	in           io.WriteCloser // what is typed into it; nil without talk
	seen         int64          // how much of its log job_send has shown
}

type JobInfo struct {
	ID           int
	Command, Log string
	Running      bool
	Exit         int
	Took         time.Duration
}

func (j *job) running() bool {
	select {
	case <-j.done:
		return false
	default:
		return true
	}
}

func (j *job) status() string {
	switch {
	case j.running():
		return fmt.Sprintf("job %d: running for %s", j.id, time.Since(j.start).Round(time.Second))
	case j.stopped.Load():
		return fmt.Sprintf("job %d: stopped after %s", j.id, j.took.Round(time.Second))
	case j.capd:
		return fmt.Sprintf("job %d: killed at the %s cap", j.id, jobCap)
	}
	return fmt.Sprintf("job %d: exited %d after %s", j.id, j.exit, j.took.Round(time.Second))
}

// talkEnv: programs ask the terminal's name how to color and page.
var talkEnv = []string{"TERM=dumb", "SHELL=/bin/bash"}

// jobStart runs command in the background. talk gives it a terminal that jobSend types into: without one a C program holds its output back
// until it ends, and gdb or a shell shows no prompt.
func (t *Tools) jobStart(ctx context.Context, command string, talk bool) Result {
	if err := t.checkCommand(command); err != nil {
		return t.scopeBlocked(command, err)
	}
	if r, ok := t.allowed(ctx, "job_start", command); !ok {
		return r
	}
	if t.Box.Spill == "" {
		return Result{Out: "(job not started: no folder for job logs)", Input: command}
	}
	t = t.shared() // same box and scope
	t.jobMu.Lock()
	defer t.jobMu.Unlock()
	id := len(t.jobs) + 1
	log := filepath.Join(t.Box.Spill, fmt.Sprintf("job-%d.log", id))
	os.Remove(log) // a command may have left a link there: O_EXCL follows none
	f, err := os.OpenFile(log, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return Result{Out: "(job not started: " + cause(err).Error() + ")", Input: command}
	}
	jctx, cancel := context.WithTimeout(context.Background(), jobCap) // not ctx: the job outlives this step
	if t.Watch != nil {
		var stop context.CancelFunc
		jctx, stop = t.Watch(jctx)
		cancel = both(stop, cancel)
	}
	b := t.box()
	b.Net = b.Net && len(t.Stopped()) == 0
	end := func() string { return "" }
	if b.Net {
		jctx, end = t.watch(jctx, command)
	}
	argv := []string{"bash", "-c", command}
	if talk {
		b.Env = append(b.Env[:len(b.Env):len(b.Env)], talkEnv...)
		argv = []string{"script", "-q", "-e", "-f", "-E", "never", "-c", command, "/dev/null"}
	}
	cmd := b.command(jctx, argv...)
	cmd.Stdout, cmd.Stderr = f, f
	var in io.WriteCloser
	if talk {
		in, err = cmd.StdinPipe()
	}
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		cancel()
		f.Close()
		return Result{Out: "(job not started: " + err.Error() + ")", Input: command}
	}
	j := &job{id: id, command: command, log: log, start: time.Now(), cancel: cancel, done: make(chan struct{}), in: in}
	go func() {
		cmd.Wait()
		j.exit, j.took, j.capd = cmd.ProcessState.ExitCode(), time.Since(j.start), errors.Is(jctx.Err(), context.DeadlineExceeded)
		if why := end(); why != "" {
			fmt.Fprintln(f, "\n[osm] Ended early: "+why)
		}
		f.Close()
		close(j.done)
		cancel()
	}()
	t.jobs = append(t.jobs, j)
	if talk {
		return Result{Out: fmt.Sprintf("job %d started; type into it with job_send. It says:\n%s", id, j.answer(ctx, 5*time.Second)), Input: command, Ran: true}
	}
	return Result{Out: fmt.Sprintf("job %d started; log: %s", id, log), Input: command}
}

func both(a, b context.CancelFunc) context.CancelFunc { return func() { a(); b() } }

func (t *Tools) job(id int) *job {
	t = t.shared()
	t.jobMu.Lock()
	defer t.jobMu.Unlock()
	if id < 1 || id > len(t.jobs) {
		return nil
	}
	return t.jobs[id-1]
}

func (t *Tools) jobCheck(ctx context.Context, id, wait int) Result {
	j := t.job(id)
	if j == nil {
		return Result{Out: fmt.Sprintf("no job %d", id)}
	}
	select {
	case <-j.done:
	case <-ctx.Done():
	case <-time.After(time.Duration(min(max(wait, 0), 120)) * time.Second):
	}
	out := j.status() + "\n" + tailLines(j.log, 40)
	if r := []rune(out); len(r) > MaxOut {
		out = "(earlier output: " + j.log + ")\n" + string(r[len(r)-MaxOut:])
	}
	return Result{Out: strings.TrimRight(out, "\n"), Input: fmt.Sprintf("job %d: %s", id, j.command), Ran: true}
}

// jobSend types a line into a job that talks and returns what it answers. A line may be a command for a shell, so it passes the same checks.
func (t *Tools) jobSend(ctx context.Context, id int, text string, wait int) Result {
	in := fmt.Sprintf("job %d << %s", id, text)
	j := t.job(id)
	switch {
	case j == nil:
		return Result{Input: in, Out: fmt.Sprintf("no job %d", id)}
	case j.in == nil:
		return Result{Input: in, Out: "(not sent: start the job with talk true to type into it)"}
	case !j.running():
		return Result{Input: in, Out: "(not sent: " + j.status() + ")\n" + j.answer(ctx, 0)}
	}
	if err := t.checkCommand(text); err != nil {
		return t.scopeBlocked(in, err)
	}
	if r, ok := t.allowed(ctx, "job_start", text); !ok {
		return r
	}
	if len(text) != 1 || text[0] >= ' ' { // not a key such as Ctrl-C
		text += "\n"
	}
	if _, err := io.WriteString(j.in, text); err != nil {
		return Result{Input: in, Out: "(not sent: " + cause(err).Error() + ")"}
	}
	start := time.Now()
	out := j.answer(ctx, time.Duration(min(max(wait, 5), 120))*time.Second)
	if out == "" {
		out = "(nothing came back yet: job_check shows more later)"
	}
	return Result{Input: in, Out: t.Box.Limit(out, 0), Ran: true, Took: time.Since(start)}
}

const quiet = 300 * time.Millisecond // so long without output, and a program is taken to wait for input

// answer: what the job wrote since the last answer, once it stops writing or ends.
func (j *job) answer(ctx context.Context, wait time.Duration) string {
	size := func() int64 {
		if st, err := os.Lstat(j.log); err == nil {
			return st.Size()
		}
		return 0
	}
	last, still, end := j.seen, time.Now(), time.Now().Add(wait)
	for j.running() && ctx.Err() == nil && time.Now().Before(end) {
		if n := size(); n != last {
			last, still = n, time.Now()
		} else if last > j.seen && time.Since(still) > quiet {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	f, err := OpenPlain(j.log)
	if err != nil {
		return ""
	}
	defer f.Close()
	f.Seek(j.seen, io.SeekStart)
	b, _ := io.ReadAll(io.LimitReader(f, 8<<20))
	j.seen += int64(len(b))
	s := strings.TrimRight(escapes.ReplaceAllString(strings.ToValidUTF8(strings.ReplaceAll(string(b), "\r\n", "\n"), "\uFFFD"), ""), "\n")
	if !j.running() {
		s += "\n(" + j.status() + ")"
	}
	return s
}

var escapes = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\^_=>])`)

// tailLines: the last n lines of a file, read from its last 64 KB (a log can grow to gigabytes).
func tailLines(path string, n int) string {
	f, err := OpenPlain(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 64<<10 {
		f.Seek(-64<<10, io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	lines := strings.Split(strings.TrimRight(strings.ToValidUTF8(string(b), "\uFFFD"), "\n"), "\n")
	s := strings.Join(lines[max(0, len(lines)-n):], "\n")
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	return s
}

func (t *Tools) jobStop(id int) Result {
	if err := t.StopJob(id); err != nil {
		return Result{Out: err.Error()}
	}
	return Result{Out: fmt.Sprintf("job %d stopped", id)}
}

// StopJob kills job id's process group and waits up to 2 s for it to end.
func (t *Tools) StopJob(id int) error {
	j := t.job(id)
	if j == nil {
		return fmt.Errorf("no job %d", id)
	}
	if !j.running() {
		return fmt.Errorf("job %d already ended", id)
	}
	j.stopped.Store(true)
	j.cancel()
	select {
	case <-j.done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

// StopJobs ends every job still running (the conversation is over).
func (t *Tools) StopJobs() {
	for _, j := range t.jobs {
		if j.running() {
			t.StopJob(j.id)
		}
	}
}

func (t *Tools) Jobs() []JobInfo {
	t.jobMu.Lock()
	defer t.jobMu.Unlock()
	var out []JobInfo
	for _, j := range t.jobs {
		ji := JobInfo{ID: j.id, Command: j.command, Log: j.log, Running: j.running(), Took: time.Since(j.start)}
		if !ji.Running {
			ji.Exit, ji.Took = j.exit, j.took
		}
		out = append(out, ji)
	}
	return out
}
