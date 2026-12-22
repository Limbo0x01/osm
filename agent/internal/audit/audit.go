// Package audit is the append-only log of every command, its output hash and the engine's decision, plus the
// kill switch: while the kill file exists, every agent stops before its next model call or tool run.
package audit

import (
	"context"
	"encoding/json"
	"os"
	"time"
)

type Log struct {
	f    *os.File
	kill string
}

// Open appends to path (created 0600; never truncated). kill is the kill-switch file.
func Open(path, kill string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f, kill: kill}, nil
}

// Write appends one JSON line {"time", "kind", ...fields} in a single write, flushed to disk.
func (l *Log) Write(kind string, fields map[string]any) error {
	e := map[string]any{"time": time.Now().UTC().Format(time.RFC3339Nano), "kind": kind}
	for k, v := range fields {
		e[k] = v
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return l.f.Sync()
}

func (l *Log) Killed() bool {
	_, err := os.Stat(l.kill)
	return err == nil
}

// Watch returns ctx, cancelled within a second of the kill file appearing. Call the cancel function when done.
func (l *Log) Watch(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for !l.Killed() {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
		cancel()
	}()
	return ctx, cancel
}

func (l *Log) Close() error { return l.f.Close() }
