#!/bin/sh
# One-time setup on Linux: Go, bubblewrap, prlimit, pasta and nftables for the command jail (plus, on Ubuntu 24.04 and later, the AppArmor
# rule bwrap needs), then build osm and its graph, put osm on your PATH and add it to Claude Code if that is installed. /update runs this too. Safe to run again; asks for sudo only when
# something system-wide is missing.
set -e
cd "$(dirname "$0")"
# root on a small server often has no sudo, and needs none
[ "$(id -u)" != 0 ] || command -v sudo >/dev/null || sudo() { [ "$1" != -n ] || shift; "$@"; }
[ "$(uname -s)" = Linux ] || { echo "osm needs Linux: the agent's commands run in a bubblewrap jail. On a Mac it runs in a small Linux VM: see \"On macOS\" in docs/getting-started.md"; exit 1; }
trap '[ $? = 0 ] || echo "osm is NOT installed yet: see the message above, then run ./setup.sh again"' EXIT

# pkg NAMES...: install packages. A fresh or old system's package list is often stale: update it and try once more
pkg() {
	if command -v apt-get >/dev/null; then sudo apt-get install -y "$@" || { sudo apt-get update && sudo apt-get install -y "$@"; }
	elif command -v dnf >/dev/null; then sudo dnf install -y "$@"
	elif command -v pacman >/dev/null; then sudo pacman -S --needed --noconfirm "$@"
	else false
	fi || { echo "couldn't install $*: install it with your package manager, then run this again"; exit 1; }
}

# Go builds osm. Kali and most others come without it, and go.dev's own lands off the PATH
PATH="$PATH:/usr/local/go/bin"
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" # Debian and Fedora turn off that go fetches the version go.mod names
if ! command -v go >/dev/null; then
	echo "installing Go"
	if command -v apt-get >/dev/null; then pkg golang-go
	elif command -v dnf >/dev/null; then pkg golang
	else pkg go
	fi
fi
# the Go that go.mod names comes over https, and a bare server or container has no certificates to check that with
[ -e /etc/ssl/certs/ca-certificates.crt ] || [ -e /etc/pki/tls/certs/ca-bundle.crt ] || [ -e /etc/ssl/cert.pem ] || pkg ca-certificates
v=$(go env GOVERSION) v=${v#go1.} v=${v%%[!0-9]*}
[ "${v:-0}" -ge 21 ] || { echo "Go here is too old ($(go version)): install 1.21 or newer from https://go.dev/dl/, then run this again"; exit 1; }

# 1. bubblewrap (the jail) and prlimit (its memory and file-size limits)
if ! command -v bwrap >/dev/null || ! command -v prlimit >/dev/null; then
	echo "installing bubblewrap and util-linux (prlimit)"
	pkg bubblewrap util-linux
fi

# pasta (passt) and nftables: the jail's own network, which reaches only the scope. nft lives in sbin, off a user's PATH
if ! command -v pasta >/dev/null || ! PATH="$PATH:/usr/sbin:/sbin" command -v nft >/dev/null; then
	echo "installing passt (pasta) and nftables"
	pkg passt nftables
fi

# a clipboard tool: without one, copies only go by OSC 52, which GNOME Terminal and other VTE terminals ignore. osm
# works without it, so nothing here ends the setup
if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && ! command -v wl-copy >/dev/null && ! command -v xclip >/dev/null && ! command -v xsel >/dev/null; then
	if [ -t 0 ] || sudo -n true 2>/dev/null; then # /update in the chat can't ask for a password
		echo "installing wl-clipboard and xclip (so copies reach your clipboard)"
		(pkg wl-clipboard xclip) || true
	fi
fi

# 2. Ubuntu 25.04+ and systems built on it ship an AppArmor profile for bwrap that takes away the capability to load firewall rules: bwrap runs, but
# jobs with a target don't. Test the way the jail runs, and disable that profile; 2b then gives bwrap the one osm needs
netok() { PATH="$PATH:/usr/sbin:/sbin" bwrap --ro-bind / / --dev /dev --unshare-user --uid 0 --gid 0 --unshare-net --cap-add ALL nft list ruleset >/dev/null 2>&1; }
if ! netok; then
	for prof in /etc/apparmor.d/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict-patched; do
		off=/etc/apparmor.d/disable/${prof##*/}
		[ -e "$prof" ] && [ ! -e "$off" ] || continue
		if ! [ -t 0 ] && ! sudo -n true 2>/dev/null; then # /update in the chat can't ask for a password
			echo "jobs with a target can't run yet: $prof is in the way. Run ./setup.sh in a terminal"
			break
		fi
		echo "$prof keeps osm's network sandbox from loading its firewall rules: disabling it (to undo: sudo rm $off)"
		sudo mkdir -p /etc/apparmor.d/disable
		sudo ln -s "$prof" "$off"
		sudo apparmor_parser -R "$prof" || true
	done
fi

# 2b. Ubuntu 24.04+ blocks unprivileged user namespaces through AppArmor: allow them for bwrap alone
if ! bwrap --ro-bind / / --unshare-net true 2>/dev/null; then
	if [ -d /etc/apparmor.d ]; then
		bw=$(readlink -f "$(command -v bwrap)")
		echo "bwrap is blocked; adding /etc/apparmor.d/bwrap so $bw (and nothing else) may use user namespaces"
		sudo tee /etc/apparmor.d/bwrap >/dev/null <<EOF
abi <abi/4.0>,
include <tunables/global>

profile bwrap $bw flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
EOF
		sudo apparmor_parser -r /etc/apparmor.d/bwrap
	fi
	bwrap --ro-bind / / --unshare-net true || { echo "bwrap still can't run: see docs/troubleshooting.md"; exit 1; }
fi
netok || echo "warning: the network sandbox can't load its firewall rules, so jobs with a target won't run: see docs/troubleshooting.md"

# 3. build, link onto PATH, copy the bundled playbooks and learned lessons (never over what you edited)
./build.sh
mkdir -p "$HOME/.local/bin" "$HOME/.osm/skills" "$HOME/.osm/lessons"
ln -sf "$PWD/osm" "$HOME/.local/bin/osm"
for k in skills lessons; do
	for d in ../"$k"/*/; do
		n=$(basename "$d")
		[ -e "$HOME/.osm/$k/$n" ] || { cp -r "$d" "$HOME/.osm/$k/$n"; continue; }
		find "$d" -type f | while read -r f; do # an update: of files that git knows as an earlier version of ours, so nobody edited them
			to="$HOME/.osm/$k/$n/${f#"$d"}"
			if [ -f "$to" ] && ! cmp -s "$f" "$to" && git cat-file -e "$(git hash-object "$to")" 2>/dev/null; then cp "$f" "$to"; fi
		done
	done
done
echo "playbooks: $(ls "$HOME"/.osm/skills/*/SKILL.md | wc -l | tr -d ' ') in ~/.osm/skills, lessons: $(ls "$HOME"/.osm/lessons/*/SKILL.md | wc -l | tr -d ' ') in ~/.osm/lessons"
new=
# "osm" must start it in this very terminal: Kali, for one, has no ~/.local/bin on its PATH
ours() { [ "$(readlink -f "$(command -v osm)")" = "$(readlink -f osm)" ]; }
if ! ours; then
	if { [ -t 0 ] || sudo -n true 2>/dev/null; } && [ ! -e /usr/local/bin/osm ]; then
		echo "~/.local/bin is not on your PATH: linking osm into /usr/local/bin, which is"
		sudo mkdir -p /usr/local/bin && sudo ln -sf "$HOME/.local/bin/osm" /usr/local/bin/osm || true
	fi
	if ! ours; then # no sudo, or another osm comes first: the shell's own PATH, from the next terminal on
		rc=$HOME/.profile
		case "$SHELL" in */zsh) rc=$HOME/.zshrc ;; */bash) rc=$HOME/.bashrc ;; esac
		grep -qs '# osm$' "$rc" || echo 'export PATH="$HOME/.local/bin:$PATH" # osm' >>"$rc"
		new=1
	fi
fi
trap - EXIT
"$HOME/.local/bin/osm" -version

# 4. Claude Code, if it is here, can guide osm. Added once: who removes it doesn't get it back with the next update
if command -v claude >/dev/null && [ ! -e "$HOME/.osm/claude-mcp-added" ]; then
	if out=$(timeout 30 claude mcp add --scope user osm -- "$HOME/.local/bin/osm" -mcp </dev/null 2>&1); then
		touch "$HOME/.osm/claude-mcp-added"
		echo "Claude Code can now give osm goals and guide it, from its next session on (undo: claude mcp remove --scope user osm)"
	else
		case "$out" in
		*"already exists"*) touch "$HOME/.osm/claude-mcp-added" ;; # added by hand: left as it is
		*) echo "to let Claude Code guide osm: claude mcp add --scope user osm -- $HOME/.local/bin/osm -mcp" ;;
		esac
	fi
fi

# 5. the graph (/graph): its engine and, where there is a screen, its window. osm works without it, so nothing here ends the setup
has() { for h; do echo "#include <$h>"; done | c++ -std=c++20 -E -x c++ - >/dev/null 2>&1; }
screen=${DISPLAY:-$WAYLAND_DISPLAY}
if ! command -v cmake >/dev/null || ! command -v make >/dev/null || ! has sqlite3.h || { [ -n "$screen" ] && ! has X11/Xlib.h EGL/egl.h GLES3/gl3.h; }; then
	if [ -t 0 ] || sudo -n true 2>/dev/null; then # /update in the chat can't ask for a password
		echo "installing what builds the graph: a C++ compiler, cmake, SQLite"
		if command -v apt-get >/dev/null; then
			set -- g++ make cmake libsqlite3-dev ${screen:+libx11-dev libegl-dev libgles-dev}
			sudo apt-get install -y "$@" || { sudo apt-get update && sudo apt-get install -y "$@"; } || true
		elif command -v dnf >/dev/null; then sudo dnf install -y gcc-c++ make cmake sqlite-devel ${screen:+libX11-devel libglvnd-devel} || true
		elif command -v pacman >/dev/null; then sudo pacman -S --needed --noconfirm gcc make cmake sqlite ${screen:+libx11 libglvnd} || true
		fi
	fi
fi
if ! ./dashboard/build.sh; then
	rm -f osm-graph graph-view # an older engine doesn't fit the new osm
	echo "osm is ready, but without /graph: run $PWD/setup.sh in a terminal to add it (it needs a C++20 compiler, cmake and SQLite)"
fi

# 6. the programs /recon works with: asked first, because building them takes a few minutes
missing=
for t in subfinder bbot amass naabu nmap; do
	PATH="$PATH:${GOBIN:-${GOPATH:-$HOME/go}/bin}:$HOME/.local/bin" command -v $t >/dev/null || missing="$missing $t"
done
if [ -n "$missing" ]; then
	a=n
	if [ -t 0 ]; then printf "recon also uses:%s. Install now? [Y/n] " "$missing"; read -r a || a=n; fi
	case "$a" in
	[nN]*) echo "for recon, later: osm -install-tools (or /install-tools in the chat) installs$missing" ;;
	*) "$HOME/.local/bin/osm" -install-tools || echo "osm itself is ready. osm -install-tools tries the rest again" ;;
	esac
fi
if [ -n "$new" ]; then
	echo "ready, from your next terminal on: $rc now puts ~/.local/bin on your PATH. To use osm in this one, first run:"
	echo '  export PATH="$HOME/.local/bin:$PATH"'
else
	echo "ready: cd into a work folder and run osm (for CTFs, osm -ctf-tools installs the programs)"
fi
