package tools

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Memory is one file of notes, one per line, kept across sessions (~/.osm/memory/notes.md, outside the jail).
// Nothing from it reaches the model until the model loads memory.

func Notes(path string) []string {
	b, _ := os.ReadFile(path)
	var n []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			n = append(n, l)
		}
	}
	return n
}

// Remember appends one note (its newlines become spaces).
func Remember(path, note string) error {
	note = strings.Join(strings.Fields(note), " ")
	if note == "" {
		return errors.New("empty note")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(note + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Forget removes note n (from 1).
func Forget(path string, n int) error {
	notes := Notes(path)
	if n < 1 || n > len(notes) {
		return fmt.Errorf("no note %d (there are %d)", n, len(notes))
	}
	notes = append(notes[:n-1], notes[n:]...)
	return os.WriteFile(path, []byte(strings.Join(append(notes, ""), "\n")), 0o600)
}

// notesText: the notes for the model, numbered, first 4,000 chars.
func notesText(path string) string {
	n := Notes(path)
	if len(n) == 0 {
		return "(no notes yet)"
	}
	var b strings.Builder
	b.WriteString("notes from earlier sessions:")
	for i, l := range n {
		fmt.Fprintf(&b, "\n%d. %s", i+1, l)
	}
	s := []rune(b.String())
	return string(s[:min(len(s), 4000)])
}
