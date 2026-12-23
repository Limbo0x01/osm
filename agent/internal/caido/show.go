package caido

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Item is one line of a listing. URL is set when it is about one request, or one host.
type Item struct{ URL, Text string }

// Lists: what Show can list.
var Lists = []string{"projects", "hosts", "scopes", "findings", "replays", "filters", "workflows", "rules"}

const listed = 100 // entries of a list

type project struct {
	ID, Name, UpdatedAt, Status string
	Size                        int64
	Temporary                   bool
}

func (c *Client) projects(ctx context.Context) (all []project, open string, err error) {
	var r struct {
		Projects       []project
		CurrentProject *struct{ Project struct{ ID string } }
	}
	if err = c.query(ctx, `{projects{id name size updatedAt status temporary} currentProject{project{id}}}`, nil, &r); err == nil && r.CurrentProject != nil {
		open = r.CurrentProject.Project.ID
	}
	return r.Projects, open, err
}

// Show lists one of Lists.
func (c *Client) Show(ctx context.Context, what string) (out []Item, err error) {
	add := func(url, f string, a ...any) { out = append(out, Item{url, fmt.Sprintf(f, a...)}) }
	onOff := map[bool]string{true: "on", false: "off"}
	switch what {
	case "projects":
		ps, open, err := c.projects(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			day, _, _ := strings.Cut(p.UpdatedAt, "T")
			add("", "%s%s, %.1f MB, last changed %s%s%s", p.Name, map[bool]string{true: "  <- open now"}[p.ID == open], float64(p.Size)/1e6, day,
				map[bool]string{true: ", temporary"}[p.Temporary], map[bool]string{true: ", " + strings.ToLower(p.Status)}[p.Status != "READY"])
		}
	case "hosts":
		var r struct {
			SitemapRootEntries struct {
				Nodes []struct {
					Label    string
					Metadata struct {
						IsTLS bool
						Port  int
					}
				}
			}
		}
		if err = c.query(ctx, `{sitemapRootEntries{nodes{label metadata{... on SitemapEntryMetadataDomain{isTls port}}}}}`, nil, &r); err != nil {
			return nil, err
		}
		for _, n := range r.SitemapRootEntries.Nodes {
			u := strings.TrimSuffix(Request{Host: n.Label, Port: n.Metadata.Port, TLS: n.Metadata.IsTLS}.URL(), "/")
			add(u, "%s", u)
		}
	case "scopes":
		ss, err := c.Scopes(ctx)
		if err != nil {
			return nil, err
		}
		for _, s := range ss {
			add("", "%s: in %s%s", s.Name, strings.Join(s.Allowlist, ", "), map[bool]string{true: " | out " + strings.Join(s.Denylist, ", ")}[len(s.Denylist) > 0])
		}
	case "findings":
		var r struct {
			FindingsByOffset struct {
				Nodes []struct {
					Title, Reporter string
					Request         node
				}
			}
		}
		if err = c.query(ctx, `query($l:Int){findingsByOffset(limit:$l,offset:0){nodes{title reporter request{`+fields+`}}}}`, map[string]any{"l": listed}, &r); err != nil {
			return nil, err
		}
		for _, f := range r.FindingsByOffset.Nodes {
			q := f.Request.request()
			add(q.URL(), "%s (by %s) on #%s %s %s", f.Title, f.Reporter, q.ID, q.Method, q.URL())
		}
	case "replays":
		var r struct {
			ReplaySessionCollections struct {
				Nodes []struct {
					Name     string
					Sessions []struct{ Name string }
				}
			}
		}
		if err = c.query(ctx, `query($n:Int){replaySessionCollections(first:$n){nodes{name sessions{name}}}}`, map[string]any{"n": listed}, &r); err != nil {
			return nil, err
		}
		for _, n := range r.ReplaySessionCollections.Nodes {
			for _, s := range n.Sessions {
				add("", "%s / %s", n.Name, s.Name)
			}
		}
	case "filters":
		var r struct {
			FilterPresets []struct{ Name, Alias string }
		}
		if err = c.query(ctx, `{filterPresets{name alias}}`, nil, &r); err != nil {
			return nil, err
		}
		for _, f := range r.FilterPresets {
			add("", `%s, as a filter: preset:"%s"`, f.Name, f.Alias)
		}
	case "workflows":
		var r struct {
			Workflows []struct {
				Name, Kind string
				Enabled    bool
			}
		}
		if err = c.query(ctx, `{workflows{name kind enabled}}`, nil, &r); err != nil {
			return nil, err
		}
		for _, w := range r.Workflows {
			add("", "%s (%s, %s)", w.Name, strings.ToLower(w.Kind), onOff[w.Enabled])
		}
	case "rules":
		var r struct {
			TamperRuleCollections []struct {
				Name  string
				Rules []struct {
					Name   string
					Enable *struct {
						Type string `json:"__typename"`
					}
				}
			}
		}
		if err = c.query(ctx, `{tamperRuleCollections{name rules{name enable{__typename}}}}`, nil, &r); err != nil {
			return nil, err
		}
		for _, k := range r.TamperRuleCollections {
			for _, x := range k.Rules {
				add("", "%s / %s (%s)", k.Name, x.Name, onOff[x.Enable != nil])
			}
		}
	default:
		return nil, fmt.Errorf("nothing called %q; there are: %s", what, strings.Join(Lists, ", "))
	}
	return out, nil
}

// failed: the error a mutation answers with, such as NameTakenUserError.
type failed struct {
	Type string `json:"__typename"`
}

func (f *failed) err(what string) error {
	if f == nil {
		return nil
	}
	return fmt.Errorf("Caido didn't %s: %s", what, strings.TrimSuffix(f.Type, "UserError"))
}

// OpenProject makes a project the open one: all of Caido's window moves to it.
func (c *Client) OpenProject(ctx context.Context, name string) error {
	ps, _, err := c.projects(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(ps, func(p project) bool { return strings.EqualFold(p.Name, strings.TrimSpace(name)) })
	if i < 0 {
		var have []string
		for _, p := range ps {
			have = append(have, p.Name)
		}
		return fmt.Errorf("Caido has no project %q; it has: %s", name, strings.Join(have, ", "))
	}
	var r struct{ SelectProject struct{ Error *failed } }
	if err := c.query(ctx, `mutation($i:ID!){selectProject(id:$i){error{__typename}}}`, map[string]any{"i": ps[i].ID}, &r); err != nil {
		return err
	}
	return r.SelectProject.Error.err("open the project")
}

// CreateProject makes a new project and opens it.
func (c *Client) CreateProject(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("a project needs a name")
	}
	var r struct{ CreateProject struct{ Error *failed } }
	if err := c.query(ctx, `mutation($i:CreateProjectInput!){createProject(input:$i){error{__typename}}}`,
		map[string]any{"i": map[string]any{"name": name, "temporary": false}}, &r); err != nil {
		return err
	}
	if err := r.CreateProject.Error.err("create the project"); err != nil {
		return err
	}
	return c.OpenProject(ctx, name)
}

// CreateScope adds a scope to the open project. in and out are host patterns, such as *.acme.com.
func (c *Client) CreateScope(ctx context.Context, name string, in, out []string) error {
	if strings.TrimSpace(name) == "" || len(in) == 0 {
		return errors.New("a scope needs a name and at least one host")
	}
	var r struct{ CreateScope struct{ Error *failed } }
	if err := c.query(ctx, `mutation($i:CreateScopeInput!){createScope(input:$i){error{__typename}}}`,
		map[string]any{"i": map[string]any{"name": name, "allowlist": in, "denylist": append([]string{}, out...)}}, &r); err != nil {
		return err
	}
	return r.CreateScope.Error.err("create the scope")
}
