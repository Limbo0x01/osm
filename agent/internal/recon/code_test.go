package recon

import (
	"slices"
	"testing"
	"time"
)

func TestCodeThatChanged(t *testing.T) {
	dir := t.TempDir()
	open := func() *Map {
		m, err := Open(dir, "acme.test")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	look := func(m *Map, page string, says ...string) []string {
		news, _ := m.Changed(page, says)
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		return news
	}
	m := open()
	if n := append(look(m, "app.acme.test/", "call GET /a"), look(m, "app.acme.test/", "call GET /a", "call GET /b")...); len(n) > 0 {
		t.Errorf("new in the first session: %v", n)
	}
	time.Sleep(2 * time.Millisecond)
	m = open()
	if n := look(m, "app.acme.test/", "call GET /b", "call GET /c", "role auditor"); !slices.Equal(n, []string{"call GET /c", "role auditor"}) {
		t.Errorf("%v", n)
	}
	if n := look(m, "app.acme.test/", "call GET /c"); len(n) != 1 {
		t.Errorf("a helper that looks in the same session is told too: %v", n)
	}
	if n := look(m, "app.acme.test/admin", "call GET /z"); len(n) > 0 {
		t.Errorf("a page nobody opened before has no changes: %v", n)
	}
	other := open() // another osm on the same target, and both save
	look(other, "app.acme.test/", "call GET /d")
	look(m, "app.acme.test/", "call GET /e")
	time.Sleep(2 * time.Millisecond)
	if n := look(open(), "app.acme.test/", "call GET /a", "call GET /d", "call GET /e", "call GET /z"); len(n) > 0 {
		t.Errorf("forgotten: %v", n)
	}
}
