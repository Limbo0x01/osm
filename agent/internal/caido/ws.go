package caido

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Caido says that a login was confirmed only over a websocket. This is the little of RFC 6455 and of the
// graphql-transport-ws protocol that takes: one subscription, its first event.

// next subscribes and waits for one event; ctx ends the wait.
func (c *Client) next(ctx context.Context, query string, vars map[string]any, out any) error {
	u, _ := url.Parse(c.cfg.URL)
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), map[string]string{"http": "80", "https": "443"}[u.Scheme])
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		conn = tls.Client(conn, &tls.Config{ServerName: u.Hostname()})
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	w := &ws{conn: conn, r: bufio.NewReader(conn)}
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("Caido's event connection: %w", err)
	}
	if err := w.open(u); err != nil {
		return fail(err)
	}
	if err := w.send(map[string]any{"type": "connection_init", "payload": map[string]any{}}); err != nil {
		return fail(err)
	}
	for {
		b, err := w.read()
		if err != nil {
			return fail(err)
		}
		var m struct {
			Type    string
			Payload json.RawMessage
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return fail(err)
		}
		switch m.Type {
		case "connection_ack":
			err = w.send(map[string]any{"type": "subscribe", "id": "1", "payload": map[string]any{"query": query, "variables": vars}})
		case "ping":
			err = w.send(map[string]any{"type": "pong"})
		case "next":
			var p struct {
				Data   json.RawMessage
				Errors []struct{ Message string }
			}
			if err := json.Unmarshal(m.Payload, &p); err != nil {
				return fail(err)
			}
			if len(p.Errors) > 0 {
				return errors.New("Caido: " + p.Errors[0].Message)
			}
			return json.Unmarshal(p.Data, out)
		case "error", "complete":
			return fmt.Errorf("Caido ended the wait: %.200s", m.Payload)
		}
		if err != nil {
			return fail(err)
		}
	}
}

type ws struct {
	conn net.Conn
	r    *bufio.Reader
}

func (w *ws) open(u *url.URL) error {
	k := make([]byte, 16)
	rand.Read(k)
	fmt.Fprintf(w.conn, "GET %s/ws/graphql HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n", strings.TrimRight(u.Path, "/"), u.Host, base64.StdEncoding.EncodeToString(k))
	resp, err := http.ReadResponse(w.r, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return errors.New(resp.Status)
	}
	return nil
}

func (w *ws) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return w.frame(1, b)
}

func (w *ws) frame(op byte, b []byte) error {
	h := []byte{0x80 | op}
	switch n := len(b); {
	case n < 126:
		h = append(h, 0x80|byte(n))
	case n < 1<<16:
		h = binary.BigEndian.AppendUint16(append(h, 0x80|126), uint16(n))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 0x80|127), uint64(n))
	}
	mask := make([]byte, 4) // a client must mask
	rand.Read(mask)
	h = append(h, mask...)
	for i, c := range b {
		h = append(h, c^mask[i%4])
	}
	_, err := w.conn.Write(h)
	return err
}

// read gives the next whole message, answering pings on the way.
func (w *ws) read() ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.r, h[:]); err != nil {
			return nil, err
		}
		n := uint64(h[1] & 0x7f)
		if n >= 126 {
			ext := make([]byte, map[uint64]int{126: 2, 127: 8}[n])
			if _, err := io.ReadFull(w.r, ext); err != nil {
				return nil, err
			}
			n = 0
			for _, c := range ext {
				n = n<<8 | uint64(c)
			}
		}
		if n > 1<<20 || len(msg) > 1<<20 {
			return nil, errors.New("a message too long for a login")
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(w.r, b); err != nil {
			return nil, err
		}
		switch h[0] & 0x0f {
		case 8:
			return nil, fmt.Errorf("closed: %.200s", b[min(2, len(b)):])
		case 9:
			if err := w.frame(10, b); err != nil {
				return nil, err
			}
		case 10:
		default:
			if msg = append(msg, b...); h[0]&0x80 != 0 {
				return msg, nil
			}
		}
	}
}
