// Package caido talks to the user's Caido (caido.io) over its GraphQL API: it reads the proxy history, and puts osm's
// own requests, proofs and replay tabs there.
package caido

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config is what config.json keeps: where Caido is, and the login osm got from it.
type Config struct {
	URL     string `json:"url"`
	Token   string `json:"token,omitempty"`
	Refresh string `json:"refresh,omitempty"`
}

// Client is one Caido. Saved is called with a renewed login, so the next session has it.
type Client struct {
	Saved func(Config)

	mu  sync.Mutex
	cfg Config
	err error // why recording stopped
}

var (
	// ErrLogin: Caido wants a (new) login.
	ErrLogin = errors.New("Caido wants a login: /caido connect")
	// ErrProject: Caido keeps its history per project, so without one nothing can be read or recorded.
	ErrProject = errors.New("Caido is connected, but no project is open in it. The user has to open or create one in Caido's window; then it works at once, without a new /caido connect")
	client     = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 8}, // no Proxy: it may be Caido itself
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
)

// New checks the address. The login and the user's traffic go there: only this machine, or https.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(cfg.URL, "/"))
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%q is not Caido's address, such as http://127.0.0.1:8080", cfg.URL)
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("a Caido on another machine needs https: your logins and traffic go through it")
	}
	cfg.URL = u.String()
	return &Client{cfg: cfg}, nil
}

func (c *Client) URL() string { return c.cfg.URL } // never changes

// LocalPort is the port Caido has on this machine, 0 when it is elsewhere.
func (c *Client) LocalPort() int {
	u, _ := url.Parse(c.cfg.URL)
	if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return 0
	}
	if n, _ := strconv.Atoi(u.Port()); n > 0 {
		return n
	}
	return map[string]int{"http": 80, "https": 443}[u.Scheme]
}

// post sends one query with token; out gets "data".
func (c *Client) post(ctx context.Context, token, query string, vars map[string]any, out any) error {
	b, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.cfg.URL+"/graphql", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("Caido doesn't answer: %w", err)
	}
	defer resp.Body.Close()
	var r struct {
		Data   json.RawMessage
		Errors []struct {
			Message    string
			Extensions struct {
				CAIDO struct{ Code, Reason, Message string }
			}
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&r); err != nil {
		return fmt.Errorf("no Caido at %s (HTTP %d)", c.cfg.URL, resp.StatusCode)
	}
	if len(r.Errors) > 0 {
		if e := r.Errors[0]; e.Extensions.CAIDO.Code == "AUTHORIZATION" {
			return ErrLogin
		} else if why := cmp.Or(e.Extensions.CAIDO.Reason, e.Extensions.CAIDO.Message); why != "" {
			return fmt.Errorf("Caido: %s (%s)", e.Message, strings.Join(strings.Fields(why), " "))
		} else {
			return errors.New("Caido: " + e.Message)
		}
	}
	return json.Unmarshal(r.Data, out)
}

// query is ask, and says so when what failed is that no project is open: Caido itself only speaks of its database.
func (c *Client) query(ctx context.Context, q string, vars map[string]any, out any) error {
	err := c.ask(ctx, q, vars, out)
	if err == nil || errors.Is(err, ErrLogin) || ctx.Err() != nil {
		return err
	}
	if _, project, e := c.Status(ctx); e == nil && project == "" {
		return ErrProject
	}
	return err
}

// ask is post with the login, renewed once when Caido no longer takes it.
func (c *Client) ask(ctx context.Context, q string, vars map[string]any, out any) error {
	c.mu.Lock()
	token := c.cfg.Token
	c.mu.Unlock()
	err := c.post(ctx, token, q, vars, out)
	if !errors.Is(err, ErrLogin) {
		return err
	}
	if token, err = c.renew(ctx, token); err != nil {
		return err
	}
	return c.post(ctx, token, q, vars, out)
}

type token struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
}

// renew trades the refresh token for a new login, once for all the calls that found the old one expired.
func (c *Client) renew(ctx context.Context, old string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Token != old {
		return c.cfg.Token, nil
	}
	if c.cfg.Refresh == "" {
		return "", ErrLogin
	}
	var r struct {
		P struct{ Token *token } `json:"refreshAuthenticationToken"`
	}
	if err := c.post(ctx, "", `mutation($t:Token!){refreshAuthenticationToken(refreshToken:$t){token{accessToken refreshToken}}}`,
		map[string]any{"t": c.cfg.Refresh}, &r); err != nil {
		return "", err
	}
	if r.P.Token == nil {
		return "", ErrLogin
	}
	c.keep(*r.P.Token)
	return c.cfg.Token, nil
}

// keep stores a login; mu is held.
func (c *Client) keep(t token) {
	c.cfg.Token = t.AccessToken
	if t.RefreshToken != "" {
		c.cfg.Refresh = t.RefreshToken
	}
	c.err = nil
	if c.Saved != nil {
		c.Saved(c.cfg)
	}
}

// Login gets a login the way Caido's own clients do: show gives the user the page and code to confirm, and Caido says
// when they did. A Caido started with --allow-guests needs none.
func (c *Client) Login(ctx context.Context, show func(page, code string)) error {
	var st struct{ AuthenticationState struct{ AllowGuests bool } }
	if err := c.post(ctx, "", `{authenticationState{allowGuests}}`, nil, &st); err != nil {
		return err
	}
	if st.AuthenticationState.AllowGuests {
		var r struct{ LoginAsGuest struct{ Token *token } }
		if err := c.post(ctx, "", `mutation{loginAsGuest{token{accessToken refreshToken}}}`, nil, &r); err != nil {
			return err
		}
		if t := r.LoginAsGuest.Token; t != nil {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.keep(*t)
			return nil
		}
	}
	var r struct {
		P struct {
			Request *struct {
				ID, UserCode, VerificationURL string
				ExpiresAt                     time.Time
			}
			Error *struct {
				Type string `json:"__typename"`
			}
		} `json:"startAuthenticationFlow"`
	}
	if err := c.post(ctx, "", `mutation{startAuthenticationFlow{request{id userCode verificationUrl expiresAt} error{__typename}}}`, nil, &r); err != nil {
		return err
	}
	if r.P.Request == nil {
		why := "no answer"
		if r.P.Error != nil {
			why = r.P.Error.Type
		}
		return errors.New("Caido can't start a login (" + why + "). It needs the internet, and an account in Caido itself")
	}
	ctx, cancel := context.WithDeadline(ctx, r.P.Request.ExpiresAt)
	defer cancel()
	show(r.P.Request.VerificationURL, r.P.Request.UserCode)
	var got struct{ CreatedAuthenticationToken struct{ Token *token } }
	if err := c.next(ctx, `subscription($i:ID!){createdAuthenticationToken(requestId:$i){token{accessToken refreshToken}}}`,
		map[string]any{"i": r.P.Request.ID}, &got); err != nil {
		return err
	}
	if got.CreatedAuthenticationToken.Token == nil {
		return errors.New("Caido didn't give a login")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keep(*got.CreatedAuthenticationToken.Token)
	return nil
}

// Status: Caido's version and the open project ("" for none).
func (c *Client) Status(ctx context.Context) (version, project string, err error) {
	var r struct {
		Runtime        struct{ Version string }
		CurrentProject *struct{ Project struct{ Name string } }
	}
	if err = c.ask(ctx, `{runtime{version} currentProject{project{name}}}`, nil, &r); err != nil {
		return "", "", err
	}
	if r.CurrentProject != nil {
		project = r.CurrentProject.Project.Name
	}
	return r.Runtime.Version, project, nil
}

// Request is one entry of the history. Raw and Response are set by Get only.
type Request struct {
	ID, Method, Host, Path, Query string
	Port, Status, Length          int
	TLS, Mine                     bool // Mine: osm sent it
	Raw, Response                 string
}

// URL as a browser would show it.
func (r Request) URL() string {
	scheme, def := "http", 80
	if r.TLS {
		scheme, def = "https", 443
	}
	host := r.Host
	if strings.Contains(host, ":") {
		host = "[" + strings.Trim(host, "[]") + "]"
	}
	if r.Port != def {
		host += ":" + strconv.Itoa(r.Port)
	}
	u := scheme + "://" + host + r.Path
	if r.Query != "" {
		u += "?" + strings.TrimPrefix(r.Query, "?")
	}
	return u
}

type node struct {
	ID, Method, Host, Path, Query, Raw, Source string
	Port                                       int
	IsTLS                                      bool
	Response                                   *struct {
		StatusCode, Length int
		Raw                string
	}
}

func (n node) request() Request {
	r := Request{ID: n.ID, Method: n.Method, Host: n.Host, Path: n.Path, Query: n.Query, Port: n.Port, TLS: n.IsTLS, Mine: n.Source == mine, Raw: unblob(n.Raw)}
	if n.Response != nil {
		r.Status, r.Length, r.Response = n.Response.StatusCode, n.Response.Length, unblob(n.Response.Raw)
	}
	return r
}

func unblob(s string) string {
	b, _ := base64.StdEncoding.DecodeString(s)
	return string(b)
}

func blob(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

const fields = `id method host port path query isTls source`

const mine = "PLUGIN" // the source osm's own requests get

// Search gives the newest entries first; filter is HTTPQL, "" for all.
func (c *Client) Search(ctx context.Context, filter string, limit, offset int) ([]Request, error) {
	vars := map[string]any{"l": limit, "o": offset}
	if strings.TrimSpace(filter) != "" {
		vars["f"] = map[string]string{"code": filter}
	}
	var r struct{ RequestsByOffset struct{ Nodes []node } }
	if err := c.query(ctx, `query($f:HTTPQLInput,$l:Int,$o:Int){requestsByOffset(filter:$f,limit:$l,offset:$o,order:{by:ID,ordering:DESC}){nodes{`+
		fields+` response{statusCode length}}}}`, vars, &r); err != nil {
		return nil, err
	}
	var out []Request
	for _, n := range r.RequestsByOffset.Nodes {
		out = append(out, n.request())
	}
	return out, nil
}

// Get gives one entry with its whole request and response.
func (c *Client) Get(ctx context.Context, id string) (Request, error) {
	var r struct{ Request *node }
	if err := c.query(ctx, `query($i:ID!){request(id:$i){`+fields+` raw response{statusCode length raw}}}`, map[string]any{"i": id}, &r); err != nil {
		return Request{}, err
	}
	if r.Request == nil {
		return Request{}, fmt.Errorf("no request %s in Caido's history", id)
	}
	return r.Request.request(), nil
}

// Record adds a request osm sent, with its answer, to the history and the sitemap. took: how long the answer took.
// After a failure it stops, so a closed Caido costs a hunt nothing; Err says why, and a new login starts it again.
// Without an open project it goes on trying: the user may open one any time.
func (c *Client) Record(ctx context.Context, r Request, took time.Duration) (id string, err error) {
	if c.Err() != nil {
		return "", c.Err()
	}
	defer func() {
		if err != nil && ctx.Err() == nil && !errors.Is(err, ErrProject) {
			c.mu.Lock()
			c.err = err
			c.mu.Unlock()
		}
	}()
	in := map[string]any{"host": r.Host, "port": r.Port, "isTls": r.TLS, "method": r.Method, "path": r.Path, "query": r.Query,
		"source": mine, "raw": blob(r.Raw)}
	if r.Status > 0 {
		in["response"] = map[string]any{"statusCode": r.Status, "raw": blob(r.Response), "roundtripTime": took.Milliseconds()}
	}
	var out struct{ CreateRequest struct{ ID string } }
	if err := c.query(ctx, `mutation($i:CreateRequestInput!){createRequest(input:$i){id}}`, map[string]any{"i": in}, &out); err != nil {
		return "", err
	}
	var none struct{}
	return out.CreateRequest.ID, c.query(ctx, `mutation($i:ID!){createSitemapEntries(requestId:$i){__typename}}`, map[string]any{"i": out.CreateRequest.ID}, &none)
}

// Err: why recording stopped, nil while it works.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Finding puts a proven bug on request id into Caido's findings, once per title, with a replay tab ready to send.
func (c *Client) Finding(ctx context.Context, id, title, text string) error {
	var f struct {
		CreateFinding struct {
			Error *struct {
				Type string `json:"__typename"`
			}
		}
	}
	if err := c.query(ctx, `mutation($r:ID!,$i:CreateFindingInput!){createFinding(requestId:$r,input:$i){error{__typename}}}`, map[string]any{"r": id,
		"i": map[string]string{"title": title, "description": text, "reporter": "osm", "dedupeKey": "osm " + title}}, &f); err != nil {
		return err
	}
	if e := f.CreateFinding.Error; e != nil {
		return errors.New("Caido didn't take the finding: " + e.Type)
	}
	return c.Replay(ctx, id, "osm: "+title)
}

// Replay makes a Replay tab of request id, ready to send. Nothing is sent.
func (c *Client) Replay(ctx context.Context, id, name string) error {
	var s struct {
		CreateReplaySession struct{ Session *struct{ ID string } }
	}
	if err := c.query(ctx, `mutation($i:CreateReplaySessionInput!){createReplaySession(input:$i){session{id}}}`,
		map[string]any{"i": map[string]any{"kind": "HTTP", "requestSource": map[string]string{"id": id}}}, &s); err != nil {
		return err
	}
	if s.CreateReplaySession.Session == nil {
		return fmt.Errorf("Caido made no Replay tab of request %s", id)
	}
	var none struct{}
	return c.query(ctx, `mutation($i:ID!,$n:String!){renameReplaySession(id:$i,name:$n){__typename}}`,
		map[string]any{"i": s.CreateReplaySession.Session.ID, "n": name}, &none)
}

// Scope is one of the user's scopes in Caido.
type Scope struct {
	Name                string
	Allowlist, Denylist []string
}

func (c *Client) Scopes(ctx context.Context) ([]Scope, error) {
	var r struct{ Scopes []Scope }
	err := c.query(ctx, `{scopes{name allowlist denylist}}`, nil, &r)
	return r.Scopes, err
}
