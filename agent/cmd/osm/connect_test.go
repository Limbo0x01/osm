package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"osm/internal/config"
)

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:8001": "http://127.0.0.1:8001", "localhost:1234/v1/": "http://localhost:1234/v1", "192.168.1.5:80": "http://192.168.1.5:80",
		"api.example.com/v1": "https://api.example.com/v1", "http://x.test": "http://x.test", "8.8.8.8": "https://8.8.8.8",
		"": "", "ftp://x": "", "a b": "", "http://": "",
	} {
		if got, ok := address(in); got != want || ok != (want != "") {
			t.Errorf("address(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}

// A wrong key is named as such, the fields keep their text, and a bare host finds its API under /v1.
func TestConnectChecksTheKeyFirst(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/v1/models":
			http.NotFound(w, r)
		case r.Header.Get("Authorization") != "Bearer k3y-good":
			http.Error(w, "no", 401)
		default:
			w.Write([]byte(`{"data":[{"id":"big"}]}`))
		}
	}))
	defer srv.Close()
	r := newChat(t, "")
	r.start()
	r.typeKeys("/connect other\r", "lab\r", strings.TrimPrefix(srv.URL, "http://")+"\r", "wrong\r")
	r.waitFor(t, srv.URL+"/v1: key refused, HTTP 401.")
	if b, _ := os.ReadFile(r.cfgPath); strings.Contains(string(b), "lab") {
		t.Fatalf("saved with a refused key: %s", b)
	}
	r.typeKeys("\x15k3y-good\r")
	r.waitFor(t, "connected lab, models: 1")
	r.waitFor(t, "big")
	r.typeKeys("\r")
	r.waitFor(t, "model: lab/big")
	r.exit(t)
	b, _ := os.ReadFile(r.cfgPath)
	var cfg config.Config
	json.Unmarshal(b, &cfg)
	if o := cfg.Provider["lab"].Options; o.BaseURL != srv.URL+"/v1" || o.APIKey != "k3y-good" {
		t.Fatalf("saved %+v", o)
	}
	if strings.Contains(r.screen(), "k3y-good") {
		t.Fatal("the key was shown")
	}
}
