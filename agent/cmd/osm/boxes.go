package main

import (
	"strings"

	"osm/internal/term"
	"osm/internal/tools"
)

// boxes: how each mission looks in the terminal. What it does is in tools.Missions; the cards in the browser have icons of their own.
// The colors are of middling brightness: they have to show on a dark and on a light background.
var boxes = map[string]*term.Box{
	tools.Bounty: {Name: "Bug Bounty", Tag: "find+report", Color: "38;5;70", Large: art(`
     \  .-.  /
      \(o o)/
  .__.-'---'-.__.
 /   |   |   |   \
  .--|   |   |--.
 /   '.  |  .'   \
 ^     '-'-'     ^`), Small: art(`
 \  .-.  /
  \(o o)/
 --|=|=|--
  /|=|=|\
 /  '-'  \`)},
	tools.CTF: {Name: "CTF", Tag: "get flags", Color: "38;5;172", Large: art(`
 ||
 ||==============.
 ||             /
 ||  C T F {}  <
 ||             \
 ||=============='
_||_`), Small: art(`
||=======.
||  CTF <
||======='
||
||__`)},
	"pentest": {Name: "Penetration Testing", Tag: "test+verify", Color: "38;5;30", Large: art(`
        |
    .---+---.
   /    |    \
---+----X----+---
   \    |    /
    '---+---'
        |`), Small: art(`
   .-|-.
  /  |  \
--+--X--+--
  \  |  /
   '-|-'`)},
	"redteam": {Name: "Red Team", Tag: "adversary", Color: "38;5;160", Large: art(`
 \\     .^.     //
  \\   / | \   //
   \\ /  |  \ //
  <==(  X X  )==>
   // \  |  / \\
  //   \ | /   \\
 //     'v'     \\`), Small: art(`
\\   ^   //
 \\ /|\ //
 <=(X X)=>
 // \|/ \\
//   v   \\`)},
	"blueteam": {Name: "Blue Team", Tag: "detect", Color: "38;5;27", Large: art(`
.-------._.-------.
|        |        |
|    ____|____    |
|        |        |
 \       |       /
  '.     |     .'
    '-.__|__.-'`), Small: art(`
.---._.---.
|    |    |
| ---+--- |
 \   |   /
  '-.|.-'`)},
	"dfir": {Name: "DFIR", Tag: "investigate", Color: "38;5;134", Large: art(`
    .-------.
  .'  01101  '.
 /  10 .-. 01  \
 |  1 (###) 0  |
 \  01 '-' 10  /
  '.  10110  .'\\
    '-------'   \\`), Small: art(`
  .---.
 / 101 \
| (###) |
 \ 010 /\\
  '---'  \\`)},
	"malware": {Name: "Malware Research", Tag: "dissect", Color: "38;5;162", Large: art(`
.-----------.\
| 4D 5A 90  |_\
| 01 #? 10  0 1|
| 1X 0/\/\1 !0 |
|/\/\/    \/\/\|
  ?1  #0 1  0#
'-/\/\---/\/\--'`), Small: art(`
.------.\
|MZ 90 |_\
|1#X?0 01|
|/\/\/\/\|
'-0 1#-?1'`)},
	"cloud": {Name: "Cloud Security", Tag: "audit", Color: "38;5;38", Large: art(`
       .---.
   .--(     )--.
  (             )
   '--+---+---+'
     /    |    \
 [==]---[==]---[==]
   '------+------'`), Small: art(`
   .--.
 .(    ).
(__.___._)
  /  |  \
[=]-[=]-[=]`)},
	"osint": {Name: "OSINT", Tag: "discover", Color: "38;5;100", Large: art(`
    .-"""""""-.
  .'   .-|-.  /'.
 /   .'  | './   \
|---(----+/---*---|
 \   '.  |  .'   /
  '.   '-|-'   .'
    '-._____.-'`), Small: art(`
  .-"""-.
 /  .|. /\
|--(-+/--*|
 \  '|'  /
  '-...-'`)},
	"ad": {Name: "Active Directory", Tag: "map trust", Color: "38;5;99", Large: art(`
      .------.
      |  DC  |
      '--++--'
  .------++-----.
.-+-.  .-++-. .-+-.
|#=#|  |#==#| |#=#|
'---'  '----' '---'`), Small: art(`
   [DC]
 .--++--.
[#] || [#]
 |  ||  |
[#]-[]-[#]`)},
}

// How osm shows itself, asked after the mission when it starts.
const (
	inTerminal = "terminal"
	inBrowser  = "browser"
	inWindow   = "window"
)

var modes = []term.Item{
	{Label: "Terminal Mode", Value: inTerminal, Detail: "work here", Box: &term.Box{Name: "Terminal Mode", Tag: "stay here", Color: "38;5;70", Small: art(`
.---------.
| osm     |
| > _     |
|         |
'---------'`)}},
	{Label: "Browser Mode", Value: inBrowser, Detail: "the whole of osm in a page, which stays in step with this terminal", Box: &term.Box{Name: "Browser Mode", Tag: "whole panel", Color: "38;5;38", Small: art(`
.---------.
|o o o ___|
|---------|
| o--o--o |
'---------'`)}},
	{Label: "Native C++ App Mode", Value: inWindow, Detail: "the target's live graph in a window of its own; you type here", Box: &term.Box{Name: "Native C++ App Mode", Tag: "live graph", Color: "38;5;134", Small: art(`
  o-----o
 / \   / \
o--[C++]--o
 \ /   \ /
  o-----o`)}},
}

func art(s string) []string { return strings.Split(strings.Trim(s, "\n"), "\n") }
