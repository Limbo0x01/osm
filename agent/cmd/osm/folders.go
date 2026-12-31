package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Many a program in ~/.local/bin is only a link or a short script: the program itself lies elsewhere in the home (pipx and uv tools, a folder with
// tools), which the sandbox hides. programFolders finds what the programs osm knows need of it, and nothing around it: folders with tools
// also hold keys and other people's data.
func programFolders(home string, names []string) (out []string) {
	add := func(p string) {
		if p = programFolder(home, p); p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, n := range names {
		p, err := exec.LookPath(n)
		if err != nil {
			continue
		}
		for range 4 { // a link, its script, the script's python, and that one's link
			real, err := filepath.EvalSymlinks(p)
			if err != nil {
				break
			}
			if real != p {
				add(real)
			}
			line, text := script(real)
			for _, m := range homePath(home).FindAllString(text, -1) {
				if to, err := filepath.EvalSymlinks(m); err == nil {
					add(m)
					add(to) // a venv's python is a link
				}
			}
			next, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "#!")), " ")
			if !strings.HasPrefix(next, home+"/") {
				break
			}
			add(next)
			p = next
		}
	}
	return out
}

// loose: programs that stand in no $PATH folder, by where they lie in a folder with tools.
var loose = map[string]string{
	"ghidra":               "ghidra*/support/analyzeHeadless",
	"pwndbg":               "pwndbg/gdbinit.py",
	"pyinstxtractor":       "pyinstxtractor/pyinstxtractor.py",
	"SecLists":             "[Ss]ec[Ll]ists",
	"crypto-attacks":       "crypto-attacks",
	"PayloadsAllTheThings": "PayloadsAllTheThings",
	"ysoserial":            "ysoserial/ysoserial-all.jar",
}

// looseTools finds them beside the programs osm knows (folders: what programFolders found) and in the usual places.
func looseTools(home string, folders []string) map[string]string {
	places := []string{filepath.Join(home, "tools"), "/opt", "/usr/share"}
	for _, f := range folders {
		if d := filepath.Dir(f); d != home && !strings.HasPrefix(d, filepath.Join(home, ".local")+"/") && !slices.Contains(places, d) {
			places = append(places, d)
		}
	}
	out := map[string]string{}
	for name, at := range loose {
		for _, d := range places {
			if found, _ := filepath.Glob(filepath.Join(d, at)); len(found) > 0 && out[name] == "" {
				out[name] = found[len(found)-1] // the newest version
			}
		}
	}
	return out
}

// wordLists: the folder with word lists on this machine, "" without one.
func wordLists(home string) string {
	if at := looseTools(home, programFolders(home, known()))["SecLists"]; at != "" {
		return at
	}
	if at := "/usr/share/wordlists"; exists(at) { // Kali
		return at
	}
	return ""
}

// jdk: a Java that also compiles, which Ghidra needs: the one Ghidra was told of, or an installed one.
func jdk(home string) string {
	var all []string
	saved, _ := filepath.Glob(filepath.Join(home, ".config/ghidra/*/java_home.save"))
	for _, f := range saved {
		b, _ := os.ReadFile(f)
		all = append(all, strings.TrimSpace(string(b)))
	}
	for _, at := range []string{"/usr/lib/jvm/*", "/usr/local/jdk*", "/opt/jdk*"} {
		found, _ := filepath.Glob(at)
		all = append(all, found...)
	}
	for _, d := range append(all, os.Getenv("JAVA_HOME")) {
		if d != "" && exists(filepath.Join(d, "bin/javac")) {
			return d
		}
	}
	return ""
}

// toolFolders: what the sandbox must show of the home for all of them.
func toolFolders(home string) []string {
	out := programFolders(home, known())
	for _, p := range looseTools(home, out) {
		if d := programFolder(home, p); d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out
}

// scratch: a Python package that its developer builds in place writes a log each time it is loaded, or it fails (Sage).
func scratch(home string) (out []string) {
	for _, d := range programFolders(home, known()) {
		logs, _ := filepath.Glob(filepath.Join(d, "build", "*", "meson-logs"))
		out = append(out, logs...)
	}
	return out
}

func homePath(home string) *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(home) + `/[\w@%+.,/-]+`)
}

// script: a script's first line, and all of it when it is a short shell script, which may start a program elsewhere.
func script(path string) (line, text string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	b := make([]byte, 8<<10)
	n, _ := f.Read(b)
	s := string(b[:n])
	if !strings.HasPrefix(s, "#!") {
		return "", ""
	}
	if line, _, _ = strings.Cut(s, "\n"); n < len(b) && strings.HasSuffix(strings.Fields(line + " x")[0], "sh") {
		text = s
	}
	return line, text
}

// programFolder: the folder a program in the home was installed in, or the file alone when that isn't a folder of its own; "" outside the home and
// for what may hold more than a program.
func programFolder(home, p string) string {
	rel, err := filepath.Rel(home, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	parts := strings.Split(rel, "/")
	if parts[0][0] == '.' && parts[0] != ".local" && !slices.ContainsFunc(filepath.SplitList(os.Getenv("PATH")), func(d string) bool {
		return strings.HasPrefix(d+"/", filepath.Join(home, parts[0])+"/")
	}) {
		return "" // ~/.ssh, ~/.config
	}
	st, err := os.Stat(p)
	if err != nil {
		return ""
	}
	dir := parts
	if !st.IsDir() {
		dir = parts[:len(parts)-1]
	}
	if i := slices.IndexFunc(dir, func(s string) bool { return s == ".venv" || s == "venv" }); i > 0 {
		dir = dir[:i]
	} else if i := len(dir) - 1; i > 0 && slices.Contains([]string{"bin", "tools", "scripts", "support", "libexec"}, dir[i]) {
		dir = dir[:i]
	}
	if len(dir) < 2 || len(dir) == 2 && dir[0] == ".local" { // ~/Desktop, ~/.local/share
		if st.IsDir() {
			return ""
		}
		return p
	}
	return filepath.Join(home, filepath.Join(dir...))
}
