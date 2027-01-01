package tools

import (
	"strings"
	"testing"
)

func TestWebsocketLeads(t *testing.T) {
	code := `
		const ws = new WebSocket("wss://acme.test/chat?token=SECRETVALUE");
		const rel = new window.WebSocket('/live/feed');
		const io1 = io.connect("https://acme.test/socket.io/");
		fetch("https://acme.test/api/orders");
		const plain = "https://acme.test/about";
	`
	note := websocketNote(code, "wss://acme.test/notifications", "https://acme.test/sockjs/info")
	for _, want := range []string{"wss://acme.test/chat?…", "/live/feed", "socket.io", "wss://acme.test/notifications", "sockjs", "web-sockets"} {
		if !strings.Contains(note, want) {
			t.Errorf("note missing %q:\n%s", want, note)
		}
	}
	if strings.Contains(note, "SECRETVALUE") {
		t.Errorf("token value leaked:\n%s", note)
	}
	if got := websocketNote("https://acme.test/about", "fetch('/api/x')"); got != "" {
		t.Errorf("quiet page gave note: %q", got)
	}
	// dedupe
	leads := websocketLeads("wss://acme.test/chat", "wss://acme.test/chat")
	if len(leads) != 1 {
		t.Errorf("dedupe failed: %v", leads)
	}
}
