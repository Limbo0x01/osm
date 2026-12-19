package term

import "testing"

func TestCleanNeutralizesControls(t *testing.T) {
	if got := Clean("a\x1b]52;c;x\x07b\n\tc\u0085"); got != "a?]52;c;x?b\n\tc?" {
		t.Fatalf("got %q", got)
	}
}
