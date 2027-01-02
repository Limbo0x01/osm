package term

import (
	"fmt"
	"strings"
	"testing"
)

func gridOf(n int) *List {
	l := &List{Title: "Pick"}
	for i := range n {
		l.Items = append(l.Items, Item{Label: fmt.Sprint("item ", i), Value: fmt.Sprint(i), Detail: "about it",
			Box: &Box{Name: fmt.Sprintf("Name%d Testing", i), Tag: fmt.Sprintf("tag%d", i), Color: "31", Small: []string{"/---------\\", "|", "|", "|", "\\---------/"}}})
	}
	return l
}

func noColor(_, s string) string { return s }

// Whatever the size: no line is too long, there are not too many, and all boxes have one size, side by side in straight columns.
func TestBoxesFitEveryTerminal(t *testing.T) {
	for _, n := range []int{3, 8, 10} {
		for w := 10; w <= 250; w += 1 + w/100*6 { // every small size, and some of the large ones
			for h := 2; h <= 70; h += 1 + h/32*5 {
				l := gridOf(n)
				for _, l.sel = range []int{0, n - 1} {
					out := l.DrawBoxes(w, h, noColor)
					g := l.grid
					if len(out) > h {
						t.Fatalf("%d in %dx%d: %d lines", n, w, h, len(out))
					}
					for _, s := range out {
						if StrWidth(s) > w {
							t.Fatalf("%d in %dx%d: %q", n, w, h, s)
						}
					}
					if g.w == 0 { // no room for a box
						if w >= 17 && h >= 7 {
							t.Fatalf("%d in %dx%d: no boxes", n, w, h)
						}
						continue
					}
					shown := 0
					for r := range g.rows {
						top, bottom := []rune(out[1+r*g.h]), []rune(out[r*g.h+g.h])
						for c := range g.cols {
							i, x := (g.first+r)*g.cols+c, g.left+c*(g.w+1)
							if i >= n {
								continue
							}
							shown++
							want := "┌┐└┘"
							if i == l.sel {
								want = "╔╗╚╝"
							}
							if got := string([]rune{top[x], top[x+g.w-1], bottom[x], bottom[x+g.w-1]}); got != want {
								t.Fatalf("%d in %dx%d: box %d has the corners %s", n, w, h, i, got)
							}
							if l.boxAt(x+1, 2+r*g.h) != i || l.boxAt(x+g.w, 1+r*g.h+g.h) != i || l.boxAt(x+g.w+1, 2+r*g.h) != -1 {
								t.Fatalf("%d in %dx%d: a click on box %d misses it", n, w, h, i)
							}
						}
					}
					if g.h >= boxH0 && !strings.Contains(strings.Join(out, "\n"), fmt.Sprintf("tag%d", l.sel)) {
						t.Fatalf("%d in %dx%d: the selected box isn't shown", n, w, h)
					}
					if w >= 80 && h >= 23 && shown != n {
						t.Fatalf("%d in %dx%d: %d shown", n, w, h, shown)
					}
				}
			}
		}
	}
	for _, c := range []struct{ w, h, cols int }{{80, 23, 5}, {120, 29, 5}, {79, 60, 2}, {60, 60, 2}, {30, 110, 1}} {
		l := gridOf(10)
		if l.DrawBoxes(c.w, c.h, noColor); l.grid.cols != c.cols {
			t.Errorf("%dx%d: %d columns", c.w, c.h, l.grid.cols)
		}
	}
}

func TestBoxesTakeKeysAndMouse(t *testing.T) {
	l := gridOf(10)
	draw := func() string {
		return strings.Join(l.DrawBoxes(120, 29, func(sgr, s string) string { return "<" + sgr + ">" + s }), "\n")
	}
	draw()
	at := func(i int) Key {
		return Key{Code: Click, X: l.grid.left + i%5*(l.grid.w+1) + 5, Y: 2 + i/5*l.grid.h + 3}
	}
	for _, c := range []struct {
		k    Key
		want int
	}{{Key{Code: Right}, 1}, {Key{Code: Down}, 6}, {Key{Code: Down}, 6}, {Key{Code: Left}, 5}, {Key{Code: Up}, 0}, {Key{Code: Left}, 9}, {Key{Code: Tab}, 0}, {Key{Code: End}, 9}, {Key{Code: Right}, 0}, {at(3), 3}, {at(8), 8}} {
		if done, _ := l.Handle(c.k); done || l.sel != c.want {
			t.Errorf("%+v: on %d, want %d (done %v)", c.k, l.sel, c.want, done)
		}
	}
	if done, it := l.Handle(at(8)); !done || it.Value != "8" {
		t.Error("the second click on a box doesn't pick it")
	}
	h := at(2)
	h.Code = Hover
	if done, _ := l.Handle(h); done || l.sel != 8 || !strings.Contains(draw(), "<31>┌─ 3 ") {
		t.Error("the box under the mouse doesn't light up")
	}
	if l.Handle(Key{Code: Hover, X: 1, Y: 1}); strings.Contains(draw(), "<31>┌") || !strings.Contains(draw(), "<1;31>╔═ 9 ") {
		t.Error("the light stays, or the selection doesn't show")
	}
	if done, it := l.Handle(Key{Code: Rune, Rune: '0'}); !done || it.Value != "9" {
		t.Error("0 isn't the tenth")
	}
	if done, it := l.Handle(Key{Code: Rune, Rune: '4'}); !done || it.Value != "3" {
		t.Error("4 isn't the fourth")
	}
	if done, it := l.Handle(Key{Code: Esc}); !done || it != nil {
		t.Error("Esc")
	}
	var d Decoder
	if ks := d.Feed([]byte("\x1b[<35;7;8M\x1b[<32;7;8M\x1b[<0;7;8M")); len(ks) != 3 || ks[0] != (Key{Code: Hover, X: 7, Y: 8}) || ks[1].Code != DragMove || ks[2].Code != Click {
		t.Errorf("%+v", ks)
	}
}
