package main

import (
	"strings"

	"osm/internal/mcp"
)

// presets: MCP servers that /mcp add NAME knows. They run outside the sandbox, as the user, so the tools that send, attack or change
// something by themselves are hidden, and other people's packages are pinned to a version whose tools were read in their source.
var presets = map[string]struct {
	server    func() mcp.Server
	note, key string
}{
	"rea": {reaServer, "It runs outside the sandbox, as you, so its tools that run or change a target (gdb, Frida, devices) are hidden.", ""},
	"burp": {func() mcp.Server {
		return mcp.Server{URL: "http://127.0.0.1:9876/mcp", About: "the user's Burp: proxy and WebSocket history, scanner issues, Collaborator hits",
			Hide: []string{"send_*", "create_repeater_tab*", "set_*", "generate_collaborator_payload", "output_*"}}
	}, "It reads the Burp that is running, with PortSwigger's MCP extension in it. Its tools that send requests or change settings are hidden: osm sends its own, inside your scope. " +
		"The history may hold logins and hosts outside your scope: keep Burp's own question before each read on.", ""},
	"shodan": {func() mcp.Server {
		return npx("@burtthecoder/mcp-shodan@1.0.43", "SHODAN_API_KEY", "Shodan: open ports, services and DNS names of a host, seen from outside, without touching it")
	}, "What you look up goes to Shodan, and searches use your credits. It may ask about any host, and sends that host nothing. What it says is no evidence.", "SHODAN_API_KEY"},
	"virustotal": {func() mcp.Server {
		s := npx("@burtthecoder/mcp-virustotal@1.0.42", "VIRUSTOTAL_API_KEY", "VirusTotal: what is known of a file's hash, a domain or an address")
		s.Hide = []string{"get_url_report"} // it submits an address VirusTotal doesn't know, with any token in it
		return s
	}, "What you look up goes to VirusTotal (its free key is not for commercial use). Hashes only, files are never sent. What it says is no evidence.", "VIRUSTOTAL_API_KEY"},
	"programs": {func() mcp.Server {
		s := npx("bug-bounties-mcp@0.2.0", "", "bug bounty programs and disclosure contacts of companies, packages and repositories")
		s.Hide = []string{"lookup_website", "lookup_app"} // these fetch the company's own site
		return s
	}, "It searches bug-bounties.as93.net. A program's own page decides what is allowed, and /scope what osm may touch.", ""},
}

func presetNames() []string { return []string{"rea", "burp", "shodan", "virustotal", "programs"} }

func npx(pkg, key, about string) mcp.Server {
	s := mcp.Server{Command: []string{"npx", "-y", pkg}, About: about, Hearsay: true}
	if key != "" {
		s.Env = map[string]string{key: "{env:" + key + "}"}
	}
	return s
}

func isURL(s string) bool { return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") }

const reaPackage = "rea-agents@6.7.0"

// reaServer: REA as its own setup registers it with other agents, without the tools that run code or change a device:
// it isn't in the jail, and in yolo mode nobody would be asked.
func reaServer() mcp.Server {
	s := mcp.Server{Command: []string{"npx", "-y", reaPackage, "mcp"}, Hide: []string{"*gdb*", "*frida*", "*rizin*", "cutter_command",
		"capture_*", "observe_*", "push_adb_file", "install_adb_package", "uninstall_adb_package", "start_adb_*", "stop_adb_app"}}
	if h := "/opt/hopper/bin/Hopper"; exists(h) {
		s.Env = map[string]string{"HOPPER_LAUNCHER_PATH": h}
	}
	return s
}
