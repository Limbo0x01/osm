package main

import (
	"encoding/json"
	"os"
	"osm/internal/config"
	"path/filepath"
	"strings"
	"testing"
)

// fakeNpx: the MCP servers that go with a workspace can be offered on any machine.
func fakeNpx(t *testing.T) {
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "npx"), []byte("#!/bin/sh\n"), 0o755)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("SHODAN_API_KEY", "")
	t.Setenv("VIRUSTOTAL_API_KEY", "")
}

// makeWorkspace answers /workspace new: bug bounty, self-managed, no MCP servers.
func (r *chatRig) makeWorkspace(t *testing.T, name string) {
	t.Helper()
	r.then(t, "What are you working on?", "/workspace new "+name+"\r")
	r.then(t, "Who manages the program?", "\r")
	r.then(t, "type yes: ", "\r")
	r.then(t, "not added", "\r")
}

func TestWorkspacesInTheChat(t *testing.T) {
	t.Setenv(config.WorkspaceEnv, "")
	fakeNpx(t)
	r := newChat(t, "", reply("hello from acme", ""), reply("hello from shop", ""))
	r.opts.Choose = true
	old := filepath.Join(r.opts.Home, ".osm", "runs", "20260101-000000")
	os.MkdirAll(old, 0o700)
	r.start()
	r.waitFor(t, "What are you working on?")
	r.typeKeys("\r")
	r.waitFor(t, "name your first workspace")
	r.typeKeys("../x\r")
	r.waitFor(t, "can't be a workspace's name")
	r.typeKeys("Acme Corp\r")
	r.waitFor(t, "Self-managed")
	r.typeKeys("\r")
	r.waitFor(t, "workspace Acme-Corp (bug bounty, Self-managed)")
	r.waitFor(t, "type yes: ")
	r.typeKeys("\r")
	r.waitFor(t, "not added")
	if runWorkspace(old) != "Acme-Corp" {
		t.Error("the chats so far aren't in the first workspace")
	}
	r.typeKeys("/scope *.acme.test\r")
	r.waitFor(t, "scope: *.acme.test")
	r.typeKeys("/rules header X-Bug-Bounty: me\r")
	r.waitFor(t, "every request carries X-Bug-Bounty: me")
	r.typeKeys("/rules note no scans of the checkout\r")
	r.waitFor(t, "the agent is told: no scans of the checkout")
	r.typeKeys("/memory add login is on sso\r")
	r.waitFor(t, "saved")
	r.typeKeys("hi acme\r")
	r.waitFor(t, "hello from acme")
	r.waitFor(t, " t/s · workspace Acme-Corp")             // the line under the input
	r.waitFor(t, "(server's model) · workspace Acme-Corp") // and while it works
	r.fake.mu.Lock()
	first, _ := json.Marshal(r.fake.bodies[0])
	r.fake.mu.Unlock()
	if !strings.Contains(string(first), "Keep to them, and say so if a task would break one:\\n- no scans of the checkout") {
		t.Error("the agent didn't get the program's rule")
	}

	// another target: none of the first comes along
	r.then(t, "What are you working on?", "/ws new shop\r")
	r.then(t, "Who manages the program?", "\r")
	r.then(t, "workspace shop (bug bounty, Immunefi)", "Immune\r")
	r.waitFor(t, "It may touch only this machine")
	r.waitFor(t, "type yes: ")
	r.then(t, "not added", "\r")
	r.typeKeys("/rules\r")
	r.waitFor(t, "no program rules")
	r.typeKeys("/memory\r")
	r.waitFor(t, "no notes yet")
	r.typeKeys("/resume\r")
	r.waitFor(t, "no saved conversations yet")
	r.typeKeys("hi shop\r")
	r.waitFor(t, "hello from shop")
	r.fake.mu.Lock()
	sent, _ := json.Marshal(r.fake.bodies[len(r.fake.bodies)-1])
	r.fake.mu.Unlock()
	if s := strings.ToLower(string(sent)); strings.Contains(s, "acme.test") || strings.Contains(s, "acme-corp") || strings.Contains(s, "login is on sso") || strings.Contains(s, "checkout") || strings.Contains(s, "x-bug-bounty") {
		t.Error("the model heard of the first target")
	}
	r.typeKeys("/ws delete shop\r")
	r.waitFor(t, "is open here")
	r.typeKeys("/exit\r")
	<-r.code

	// opened again: the list, with the last one selected
	os.Setenv(config.WorkspaceEnv, "")
	r = r.again()
	r.start()
	r.waitFor(t, "What are you working on?")
	r.typeKeys("\r")
	r.waitFor(t, "+ new workspace")
	r.typeKeys("\r")
	r.waitFor(t, "workspace shop")
	r.typeKeys("/ws Acme-Corp\r")
	r.waitFor(t, "workspace Acme-Corp")
	r.typeKeys("/ws show\r")
	r.waitFor(t, "every request carries X-Bug-Bounty: me")
	r.waitFor(t, "1. login is on sso")
	r.typeKeys("/ws delete shop\r")
	r.waitFor(t, "type yes")
	r.typeKeys("yes\r")
	r.waitFor(t, "deleted shop")
	r.exit(t)
	if l := config.Workspaces(r.cfgPath); len(l) != 1 {
		t.Errorf("left: %v", l)
	}

	// Esc goes back to the first question, and there it leaves
	os.Setenv(config.WorkspaceEnv, "")
	r = r.again()
	r.start()
	r.waitFor(t, "What are you working on?")
	r.then(t, "+ new workspace", "\r")
	r.then(t, "What are you working on?", "\x1b")
	r.typeKeys("\x1b")
	if c := <-r.code; c != 0 {
		t.Errorf("exit %d", c)
	}
}
