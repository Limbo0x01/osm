package term

import (
	"reflect"
	"testing"
)

func codes(ks []Key) []Code {
	var cs []Code
	for _, k := range ks {
		cs = append(cs, k.Code)
	}
	return cs
}

func TestDecoderKeys(t *testing.T) {
	cases := []struct {
		in   string
		want []Code
	}{
		{"ab", []Code{Rune, Rune}},
		{"\r", []Code{Enter}},
		{"\x7f", []Code{Backspace}},
		{"\x1b[A\x1b[B\x1b[C\x1b[D", []Code{Up, Down, Right, Left}},
		{"\x1b[H\x1b[F\x1b[1~\x1b[4~\x1bOH", []Code{Home, End, Home, End, Home}},
		{"\x1b[3~", []Code{Delete}},
		{"\x01\x03\x04\x05\x15\x17\t", []Code{CtrlA, CtrlC, CtrlD, CtrlE, CtrlU, CtrlW, Tab}},
		{"\x0f\x02\x0e", []Code{CtrlO, CtrlB, CtrlN}},
		{"\x1b", []Code{Esc}},
	}
	for _, c := range cases {
		var d Decoder
		if got := codes(d.Feed([]byte(c.in))); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: got %v want %v", c.in, got, c.want)
		}
	}
	var d Decoder // SGR mouse: press only, left button only
	if ks := d.Feed([]byte("\x1b[<0;10;7M")); len(ks) != 1 || ks[0].Code != Click || ks[0].X != 10 || ks[0].Y != 7 {
		t.Fatalf("click: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<0;10;7m")); len(ks) != 1 || ks[0].Code != DragEnd || ks[0].X != 10 || ks[0].Y != 7 {
		t.Fatalf("release: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<32;5;3M")); len(ks) != 1 || ks[0].Code != DragMove || ks[0].X != 5 || ks[0].Y != 3 {
		t.Fatalf("drag motion: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<35;5;3M")); len(ks) != 0 { // hover motion (no button held): ignored
		t.Fatalf("hover motion: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<1;5;3M")); len(ks) != 0 { // middle button: not a copy
		t.Fatalf("middle press: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<2;5;3M")); len(ks) != 1 || ks[0].Code != RClick || ks[0].X != 5 || ks[0].Y != 3 {
		t.Fatalf("right click: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<34;6;3M")); len(ks) != 0 { // motion with the right button held: not another copy
		t.Fatalf("right drag: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<2;5;3m")); len(ks) != 0 { // right release: ignored
		t.Fatalf("right release: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<64;5;3M")); len(ks) != 1 || ks[0].Code != WheelUp {
		t.Fatalf("wheel up: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[<65;5;3M")); len(ks) != 1 || ks[0].Code != WheelDn {
		t.Fatalf("wheel down: %+v", ks)
	}
	if ks := d.Feed([]byte("\x1b[5~\x1b[6~")); len(ks) != 2 || ks[0].Code != PageUp || ks[1].Code != PageDn {
		t.Fatalf("page keys: %+v", ks)
	}
	if ks := d.Feed([]byte("é")); len(ks) != 1 || ks[0].Rune != 'é' {
		t.Fatalf("utf-8: %+v", ks)
	}
	if ks := append(d.Feed([]byte{0xc3}), d.Feed([]byte{0xa9})...); len(ks) != 1 || ks[0].Rune != 'é' {
		t.Fatalf("utf-8 split across reads: %+v", ks)
	}
}

func TestPasteAcrossChunks(t *testing.T) {
	var d Decoder
	var ks []Key
	for _, c := range []string{"\x1b[200~line1\r\nli", "ne2\x1b[2", "01~x"} {
		ks = append(ks, d.Feed([]byte(c))...)
	}
	if len(ks) != 2 || ks[0].Code != Paste || ks[0].Text != "line1\nline2" || ks[1].Code != Rune || ks[1].Rune != 'x' {
		t.Fatalf("got %+v", ks)
	}
}

func TestAltEnterIsNewline(t *testing.T) {
	var d Decoder
	if k := d.Feed([]byte("\x1b\r")); len(k) != 1 || k[0].Code != Newline {
		t.Fatalf("%+v", k)
	}
}

func TestAltArrowsJumpBetweenMessages(t *testing.T) {
	var d Decoder
	for in, want := range map[string]Code{"\x1b[1;3A": MsgUp, "\x1b[1;5A": MsgUp, "\x1b[1;3B": MsgDn, "\x1b[1;5B": MsgDn, "\x1b[A": Up, "\x1b[1;2A": Up} {
		if ks := d.Feed([]byte(in)); len(ks) != 1 || ks[0].Code != want {
			t.Errorf("%q: %+v, want %v", in, ks, want)
		}
	}
}
