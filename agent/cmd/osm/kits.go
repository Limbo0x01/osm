package main

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// kits: programs for CTF work, and for the playbooks they go with. TestKits runs every line here as it stands, on a small sample in the sandbox:
// the model gets commands that work and needn't look for programs, read their help or guess their flags.
// {at}: where a loose program was found. {jdk}, {python}: what it runs with. {skills}: the playbooks' folder.
var kits = []struct{ name, books, how, gives string }{
	{"checksec", "ctf-pwn", "checksec --file=./chal", "the protections"},
	{"gdb", "ctf-pwn ctf-reverse", "gdb -q -batch -nx -ex 'break gets' -ex run -ex bt -ex 'info registers' -ex 'x/8gx $rsp' ./chal < in.txt", "state at a breakpoint"},
	{"pwndbg", "ctf-pwn", "gdb -q -batch -nx -x {at} -ex 'break gets' -ex run -ex vmmap -ex 'telescope $rsp 8' ./chal < in.txt", "the same with pwndbg: also heap, bins, canary, got"},
	{"ROPgadget", "ctf-pwn", "ROPgadget --binary ./chal > gadgets.txt; grep -E ' : pop r[a-z0-9]+ ; ret$' gadgets.txt", "gadgets"},
	{"ropper", "ctf-pwn", "ropper --nocolor -f ./chal --search 'pop r?p' 2>/dev/null", "gadgets by pattern"},
	{"one_gadget", "ctf-pwn", "one_gadget ./libc.so.6", "addresses in a libc that give a shell, with their conditions"},
	{"patchelf", "ctf-pwn", "patchelf --set-interpreter $PWD/ld-linux-x86-64.so.2 --set-rpath $PWD ./chal", "runs it with the libc of the challenge"},
	{"seccomp-tools", "ctf-pwn", "seccomp-tools dump ./chal < /dev/null", "its seccomp filter"},
	{"ghidra", "ctf-reverse ctf-pwn ctf-malware", "JAVA_HOME={jdk} {at} /tmp p -import ./chal -scriptPath {skills}/ctf-reverse/scripts -postScript Decompile.java main 2>/dev/null | sed -n '/^\\/\\/ /,/^}/p'", "C code of the functions named (name or 0xaddress); without names of all its own"},
	{"r2", "ctf-reverse ctf-pwn ctf-malware", "r2 -q -e scr.color=0 -c 'aaa; afl; pdf @ main' ./chal 2>/dev/null", "functions, and one of them as assembly; izz: strings, axt @ ADDRESS: who uses it"},
	{"angr", "ctf-reverse", "{python} solve.py", "angr and z3 are in this Python only: import angr, angr.claripy, z3. Give a script a limit: timeout 100"},
	{"ltrace", "ctf-reverse", "ltrace ./chal < in.txt", "library calls with their arguments, such as what strcmp compares with"},
	{"jadx", "ctf-reverse", "jadx -q -d out ./app.apk; find out -name '*.java'", "Java code of an .apk, .dex, .jar or .class"},
	{"apktool", "ctf-reverse", "apktool -q d -f -o smali ./app.apk", "an app's manifest, resources and smali"},
	{"ilspycmd", "ctf-reverse ctf-malware", "ilspycmd ./app.dll", "C# code of a .NET program"},
	{"pycdc", "ctf-reverse ctf-malware", "pycdc ./m.pyc", "Python code of a .pyc"},
	{"pyinstxtractor", "ctf-reverse ctf-malware", "python3 {at} ./packed", "the .pyc files in a program made with PyInstaller"},
	{"wasm2wat", "ctf-reverse", "wasm2wat ./m.wasm", "WebAssembly as text"},
	{"upx", "ctf-reverse ctf-malware", "upx -q -d -o unpacked ./packed-upx", "the program before UPX packed it"},
	{"sage", "ctf-crypto", "sage -c 'print(factor(2^64+1))'", "SageMath: also sage FILE.sage, for lattices (LLL), curves, polynomials, CRT, discrete logs"},
	{"hashcat", "ctf-crypto ctf-web jwt", "hashcat -m 0 -a 0 --potfile-disable --quiet ./hash.txt ./words", "HASH:PASSWORD. -m 0 MD5, 100 SHA1, 1400 SHA256, 1800 sha512crypt, 3200 bcrypt, 16500 JWT. Only the processor is there, so big lists belong in a job"},
	{"SecLists", "ctf-crypto ctf-web ctf-forensics jwt", "tar xOf {at}/Passwords/Leaked-Databases/rockyou.txt.tar.gz > ~/rockyou.txt", "the rockyou list; more lists stand beside its folder"},
	{"jwt_tool", "jwt ctf-web", "T=$(cat ./token.txt); jwt_tool -b $T >/dev/null; jwt_tool -b $T -X a", "forged tokens: a is alg none; -X k -pk public.pem confuses keys. The first call only writes its settings"},
	{"dalfox", "xss", "dalfox url 'http://127.0.0.1:8000/?q=1' --silence --no-color", "reflected XSS; confirm it with prove_xss"},
	{"binwalk", "ctf-forensics ctf-misc ctf-malware", "binwalk -e ./file.bin; find _file.bin.extracted -type f", "files in a file"},
	{"foremost", "ctf-forensics", "foremost -Q -i ./file.bin -o carved; ls -R carved", "files carved from an image or a dump"},
	{"tshark", "ctf-forensics ctf-misc", "tshark -r ./cap.pcap -q -z io,phs; tshark -r ./cap.pcap -q -z follow,tcp,ascii,0", "what is in a capture, and its first conversation; -Y http.request -T fields -e http.file_data picks fields, --export-objects http,DIR files"},
	{"exiftool", "ctf-forensics ctf-misc", "exiftool -a -G1 ./pic.jpg", "all metadata"},
	{"zsteg", "ctf-forensics ctf-misc", "zsteg -a ./pic.png | grep -a -E 'text:|file:'", "text and files in the low bits of a PNG or BMP"},
	{"stegseek", "ctf-forensics ctf-misc", "stegseek --quiet ./pic.jpg ./words found.txt; cat found.txt", "what steghide hid in a JPEG or WAV, trying passwords from a list"},
	{"steghide", "ctf-forensics ctf-misc", "steghide extract -sf ./pic.jpg -p orange -xf out.txt -f; cat out.txt", "the same with a known password; -p '' for none"},
	{"vol", "ctf-forensics", "vol -q -f ./mem.raw banners.Banners", "a memory image's system. Then windows.pslist, windows.cmdline, windows.filescan, linux.bash; other systems need symbols from the internet"},
	{"zbarimg", "ctf-misc ctf-forensics", "zbarimg --quiet --raw ./qr.png", "a QR or bar code's text"},
}

// kit: the recipes that go with a playbook, of programs that are here.
func kit(home, book string) string {
	var ls []string
	loose := looseTools(home, programFolders(home, known()))
	for _, k := range kits {
		if slices.Contains(strings.Fields(k.books), book) {
			if how := recipe(home, k.name, k.how, loose); how != "" {
				ls = append(ls, "- "+how+"\n  "+k.gives)
			}
		}
	}
	if len(ls) == 0 {
		return ""
	}
	return "Installed here and tried in this sandbox, so call them as they stand, with your files' names:\n" + strings.Join(ls, "\n")
}

// recipe: a program's command with the places it has here; "" when it isn't here.
func recipe(home, name, how string, loose map[string]string) string {
	at := loose[name]
	if at == "" {
		at, _ = exec.LookPath(name)
	}
	java := ""
	if strings.Contains(how, "{jdk}") {
		java = jdk(home)
	}
	if at == "" || java == "" && strings.Contains(how, "{jdk}") {
		return ""
	}
	python := at
	if p, err := filepath.EvalSymlinks(at); err == nil {
		python = filepath.Join(filepath.Dir(p), "python")
	}
	return strings.NewReplacer("{at}", at, "{jdk}", java, "{python}", python, "{skills}", filepath.Join(home, ".osm/skills")).Replace(how)
}

// known: the names of the programs osm works with or has a recipe for.
func known() (out []string) {
	for _, p := range programs {
		out = append(out, p.name)
	}
	for _, k := range kits {
		out = append(out, k.name)
	}
	return out
}
