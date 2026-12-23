package caido

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOnlyThisMachineOrHTTPS(t *testing.T) {
	for u, ok := range map[string]bool{"http://127.0.0.1:8080": true, "http://localhost:8080/": true, "http://[::1]:8080": true, "https://caido.example.com": true,
		"http://10.0.0.5:8080": false, "http://localhost.evil.test": false, "ftp://127.0.0.1": false, "127.0.0.1:8080": false, "http://u:p@127.0.0.1": false} {
		c, err := New(Config{URL: u})
		if (err == nil) != ok {
			t.Errorf("%s: %v", u, err)
		}
		if ok && (c.LocalPort() > 0) == strings.HasPrefix(u, "https") {
			t.Errorf("%s: local port %d", u, c.LocalPort())
		}
	}
}

// serverFrame: an unmasked text frame, cut in two, as a server may send it.
func serverFrame(w io.Writer, s string) {
	for i, part := range []string{s[:len(s)/2], s[len(s)/2:]} {
		h := []byte{map[int]byte{0: 1, 1: 0x80}[i], 126}
		w.Write(append(binary.BigEndian.AppendUint16(h, uint16(len(part))), part...))
	}
}

// The login flow against a server that speaks as Caido does, then a renewed login when the first has expired.
func TestLoginAndRenewal(t *testing.T) {
	var renewals atomic.Int32
	valid := "first"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws/graphql" {
			conn, rw, _ := w.(http.Hijacker).Hijack()
			defer conn.Close()
			io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
			ws := &ws{conn: conn, r: bufio.NewReader(rw)}
			frame := func() string { // the client's: masked
				var h [2]byte
				io.ReadFull(ws.r, h[:])
				n := int(h[1] & 0x7f)
				if n == 126 {
					var e [2]byte
					io.ReadFull(ws.r, e[:])
					n = int(binary.BigEndian.Uint16(e[:]))
				}
				if h[1]&0x80 == 0 {
					t.Error("a client frame without a mask")
				}
				b := make([]byte, 4+n)
				io.ReadFull(ws.r, b)
				for i := range b[4:] {
					b[4+i] ^= b[i%4]
				}
				return string(b[4:])
			}
			if m := frame(); !strings.Contains(m, "connection_init") {
				t.Errorf("first message %s", m)
			}
			serverFrame(conn, `{"type":"connection_ack"}`)
			if m := frame(); !strings.Contains(m, `"i":"req-1"`) {
				t.Errorf("subscription %s", m)
			}
			conn.Write([]byte{0x89, 0}) // a ping
			serverFrame(conn, `{"type":"next","id":"1","payload":{"data":{"createdAuthenticationToken":{"token":{"accessToken":"first","refreshToken":"r1"}}}}}`)
			frame() // the pong
			return
		}
		var q struct{ Query string }
		json.NewDecoder(r.Body).Decode(&q)
		switch {
		case strings.Contains(q.Query, "authenticationState"):
			io.WriteString(w, `{"data":{"authenticationState":{"allowGuests":false}}}`)
		case strings.Contains(q.Query, "startAuthenticationFlow"):
			io.WriteString(w, `{"data":{"startAuthenticationFlow":{"request":{"id":"req-1","userCode":"AB-12","verificationUrl":"https://caido.test/x","expiresAt":"`+
				time.Now().Add(time.Minute).Format(time.RFC3339Nano)+`"}}}}`)
		case strings.Contains(q.Query, "refreshAuthenticationToken"):
			renewals.Add(1)
			valid = "second"
			io.WriteString(w, `{"data":{"refreshAuthenticationToken":{"token":{"accessToken":"second","refreshToken":"r2"}}}}`)
		case r.Header.Get("Authorization") != "Bearer "+valid:
			io.WriteString(w, `{"data":null,"errors":[{"message":"Operation error","extensions":{"CAIDO":{"reason":"INVALID_TOKEN","code":"AUTHORIZATION"}}}]}`)
		default:
			io.WriteString(w, `{"data":{"runtime":{"version":"1"},"currentProject":{"project":{"name":"acme"}}}}`)
		}
	}))
	defer srv.Close()
	c, err := New(Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var saved Config
	c.Saved = func(n Config) { saved = n }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, _, err := c.Status(ctx); err != ErrLogin {
		t.Fatalf("without a login: %v", err)
	}
	code := ""
	if err := c.Login(ctx, func(_, s string) { code = s }); err != nil || code != "AB-12" || saved.Token != "first" || saved.Refresh != "r1" {
		t.Fatalf("login: %v, code %q, saved %+v", err, code, saved)
	}
	if _, p, err := c.Status(ctx); err != nil || p != "acme" {
		t.Fatal(p, err)
	}
	valid = "expired"
	if _, p, err := c.Status(ctx); err != nil || p != "acme" || renewals.Load() != 1 || saved.Token != "second" || saved.Refresh != "r2" {
		t.Fatalf("renewal: %q %v, %d renewals, saved %+v", p, err, renewals.Load(), saved)
	}
}

// Without an open project Caido only says "Operation error"; osm says what to do, and records again once one is open.
func TestNoProjectOpen(t *testing.T) {
	open := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Query string }
		json.NewDecoder(r.Body).Decode(&q)
		switch {
		case strings.Contains(q.Query, "currentProject") && open:
			io.WriteString(w, `{"data":{"runtime":{"version":"1"},"currentProject":{"project":{"name":"acme"}}}}`)
		case strings.Contains(q.Query, "currentProject"):
			io.WriteString(w, `{"data":{"runtime":{"version":"1"},"currentProject":null}}`)
		case strings.Contains(q.Query, "requestsByOffset") || !open:
			io.WriteString(w, `{"data":null,"errors":[{"message":"Operation error","extensions":{"CAIDO":{"code":"INTERNAL","message":"Failed\n\nCaused by:\n  0: the disk is full"}}}]}`)
		default:
			io.WriteString(w, `{"data":{"createRequest":{"id":"5"}}}`)
		}
	}))
	defer srv.Close()
	c, _ := New(Config{URL: srv.URL, Token: "t"})
	ctx := context.Background()
	if _, err := c.Search(ctx, "", 1, 0); err != ErrProject {
		t.Error(err)
	}
	if _, err := c.Record(ctx, Request{}, 0); err != ErrProject || c.Err() != nil {
		t.Error(err, c.Err())
	}
	open = true
	if id, err := c.Record(ctx, Request{}, 0); id != "5" || err != nil {
		t.Error(id, err)
	}
	if _, err := c.Search(ctx, "", 1, 0); err == nil || !strings.Contains(err.Error(), "Caused by: 0: the disk is full") {
		t.Error("the reason is lost:", err)
	}
}

func TestURL(t *testing.T) {
	for want, r := range map[string]Request{
		"https://a.test/x?q=1":    {Host: "a.test", Port: 443, TLS: true, Path: "/x", Query: "q=1"},
		"http://a.test:443/":      {Host: "a.test", Port: 443, Path: "/"},
		"http://[::1]:3000/a":     {Host: "::1", Port: 3000, Path: "/a"},
		"https://a.test:8443/%2f": {Host: "a.test", Port: 8443, TLS: true, Path: "/%2f"},
	} {
		if r.URL() != want {
			t.Errorf("%s, want %s", r.URL(), want)
		}
	}
}
