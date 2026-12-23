package tools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

func (t *Tools) jobStart(ctx context.Context, command string) Result {
	if err := t.Scope.CheckCommand(command); err != nil {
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
	f, err := os.OpenFile(log, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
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
	cmd := b.command(jctx, "bash", "-c", command)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		cancel()
		f.Close()
		return Result{Out: "(job not started: " + err.Error() + ")", Input: command}
	}
	j := &job{id: id, command: command, log: log, start: time.Now(), cancel: cancel, done: make(chan struct{})}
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

// tailLines: the last n lines of a file, read from its last 64 KB (a log can grow to gigabytes).
func tailLines(path string, n int) string {
	f, err := os.Open(path)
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
