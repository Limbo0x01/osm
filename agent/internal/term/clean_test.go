package term

import "testing"

func TestCleanNeutralizesControls(t *testing.T) {
	if got := Clean("a\x1b]52;c;x\x07b\n\tc\u0085"); got != "a?]52;c;x?b\n\tc?" {
		t.Fatalf("got %q", got)
	}
}

func TestCleanCRLFIsANewline(t *testing.T) {
	if got := Clean("HTTP/1.0 200 OK\r\nServer: x\r\n\rhidden"); got != "HTTP/1.0 200 OK\nServer: x\n?hidden" {
		t.Fatalf("got %q", got)
	}
	if got := Clean("Content-Type: text/plain\r"); got != "Content-Type: text/plain" { // one line of a split CRLF text
		t.Fatalf("got %q", got)
	}
}
