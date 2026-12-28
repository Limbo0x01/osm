package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// kits: programs for CTF work, and for the playbooks they go with. TestKits runs every line here as it stands, on a small sample in the sandbox:
// the model gets commands that work and needn't look for programs, read their help or guess their flags.
// {at}: where a loose program was found. {jdk}, {python}: what it runs with.
// from: how /install-tools gets it: a system package, a Python program or package, a Go module; or what the user has to do.
var kits = []struct{ name, books, how, gives, from string }{
	{"checksec", "ctf-pwn", "checksec --file=./chal", "the protections", "pip pwntools"},
	{"gdb", "ctf-pwn ctf-reverse", "gdb -q -batch -nx -ex 'break gets' -ex run -ex bt -ex 'info registers' -ex 'x/8gx $rsp' ./chal < in.txt", "state at a breakpoint", "system gdb"},
	{"pwndbg", "ctf-pwn", "gdb -q -batch -nx -x {at} -ex 'break gets' -ex run -ex vmmap -ex 'telescope $rsp 8' ./chal < in.txt", "the same with pwndbg: also heap, bins, canary, got", "see https://github.com/pwndbg/pwndbg, a clone beside your other tools"},
	{"pwn", "ctf-pwn", "python3 -c \"from pwn import *; context.binary = e = ELF('./chal', checksec=False); p = process('./chal'); p.sendlineafter(b'name? ', b'A' * 72 + p64(ROP(e).find_gadget(['ret'])[0]) + p64(e.sym.win)); p.sendline(b'id'); print(p.recvall(timeout=2))\"", "pwntools: the parts of an exploit script; the lone ret aligns the stack. remote(HOST, PORT) instead of process, fmtstr_payload, shellcraft; pwn cyclic 200 > in.txt, then pwn cyclic -l 0x6161616c is the offset", "pip pwntools"},
	{"ROPgadget", "ctf-pwn", "ROPgadget --binary ./chal > gadgets.txt; grep -E ' : pop r[a-z0-9]+ ; ret$' gadgets.txt", "gadgets", "pip ROPGadget"},
	{"ropper", "ctf-pwn", "ropper --nocolor -f ./chal --search 'pop r?p' 2>/dev/null", "gadgets by pattern", "python ropper"},
	{"one_gadget", "ctf-pwn", "one_gadget ./libc.so.6", "addresses in a libc that give a shell, with their conditions", "see sudo gem install one_gadget"},
	{"patchelf", "ctf-pwn", "patchelf --set-interpreter $PWD/ld-linux-x86-64.so.2 --set-rpath $PWD ./chal", "runs it with the libc of the challenge", "system patchelf"},
	{"seccomp-tools", "ctf-pwn", "seccomp-tools dump ./chal < /dev/null", "its seccomp filter", "see sudo gem install seccomp-tools"},
	{"ghidra", "ctf-reverse ctf-pwn ctf-malware", "JAVA_HOME={jdk} {at} /tmp p -import ./chal -scriptPath $HOME -postScript Decompile.java main 2>/dev/null | sed -n '/^\\/\\/ /,/^}/p'", "C code of the functions named (name or 0xaddress); without names of all its own", "see https://github.com/NationalSecurityAgency/ghidra/releases, unpacked in ~/tools or /opt; it needs a JDK"},
	{"r2", "ctf-reverse ctf-pwn ctf-malware", "r2 -q -e scr.color=0 -c 'aaa; afl; pdf @ main' ./chal 2>/dev/null", "functions, and one of them as assembly; izz: strings, axt @ ADDRESS: who uses it", "system radare2"},
	{"angr", "ctf-reverse", "{python} solve.py", "angr and z3 are in this Python only: import angr, angr.claripy, z3. Give a script a limit: timeout 100", "python angr"},
	{"frida", "ctf-reverse", `echo "Interceptor.attach(Module.getGlobalExportByName('strcmp'), {onEnter(a) { console.log(a[0].readCString(), a[1].readCString()) }})" > hook.js; (cat in.txt; sleep 2) | timeout 20 frida -q -f ./chal -l hook.js -t 3`, "calls while it runs, with their arguments; with -e instead of -l the program would start before the hook is in place, and without the sleep a short one ends before frida shows them; onLeave(r) { r.replace(0) } changes what one returns", "python frida-tools"},
	{"qemu-aarch64", "ctf-reverse ctf-pwn", "qemu-aarch64 -strace ./chal-arm < in.txt", "only for a program of another processor, also qemu-arm, qemu-mips and so on. -L DIR: where its libraries are; -g 1234 waits for gdb-multiarch", "system qemu-user"},
	{"ltrace", "ctf-reverse", "ltrace ./chal < in.txt", "library calls with their arguments, such as what strcmp compares with", "system ltrace"},
	{"jadx", "ctf-reverse", "jadx -q -d out ./app.apk; find out -name '*.java'", "Java code of an .apk, .dex, .jar or .class", "see https://github.com/skylot/jadx/releases"},
	{"apktool", "ctf-reverse", "apktool -q d -f -o smali ./app.apk", "an app's manifest, resources and smali", "system apktool"},
	{"ilspycmd", "ctf-reverse ctf-malware", "ilspycmd ./app.dll", "C# code of a .NET program", "see https://github.com/icsharpcode/ILSpy"},
	{"pycdc", "ctf-reverse ctf-malware", "pycdc ./m.pyc", "Python code of a .pyc", "see https://github.com/zrax/pycdc"},
	{"pyinstxtractor", "ctf-reverse ctf-malware", "python3 {at} ./packed", "the .pyc files in a program made with PyInstaller", "see https://github.com/extremecoders-re/pyinstxtractor, a clone in ~/tools"},
	{"wasm2wat", "ctf-reverse", "wasm2wat ./m.wasm", "WebAssembly as text", "system wabt"},
	{"upx", "ctf-reverse ctf-malware", "upx -q -d -o unpacked ./packed-upx", "the program before UPX packed it", "system upx-ucl"},
	{"sage", "ctf-crypto", "sage -c 'print(factor(2^64+1))'", "SageMath: also sage FILE.sage, for lattices (LLL), curves, polynomials, CRT, discrete logs", "see https://doc.sagemath.org/html/en/installation"},
	{"hashcat", "ctf-crypto ctf-web jwt", "hashcat -m 0 -a 0 --potfile-disable --quiet ./hash.txt ./words", "HASH:PASSWORD. -m 0 MD5, 100 SHA1, 1400 SHA256, 1800 sha512crypt, 3200 bcrypt, 16500 JWT. Only the processor is there, so big lists belong in a job", "system hashcat"},
	{"john", "ctf-crypto ctf-forensics", "john --format=crypt --wordlist=./words ./shadow 2>/dev/null; john --show ./shadow", "passwords of a shadow file", "system john"},
	{"SecLists", "ctf-crypto ctf-web ctf-forensics jwt", "tar xOf {at}/Passwords/Leaked-Databases/rockyou.txt.tar.gz > ~/rockyou.txt", "the rockyou list; more lists stand beside its folder", "see https://github.com/danielmiessler/SecLists, a clone in ~/tools"},
	{"jwt_tool", "jwt ctf-web", "T=$(cat ./token.txt); jwt_tool -b $T >/dev/null; jwt_tool -b $T -X a", "forged tokens: a is alg none; -X k -pk public.pem confuses keys. The first call only writes its settings", "see https://github.com/ticarpi/jwt_tool"},
	{"dalfox", "xss", "dalfox url 'http://127.0.0.1:8000/?q=1' --silence --no-color", "reflected XSS; confirm it with prove_xss", "go github.com/hahwul/dalfox/v2"},
	{"binwalk", "ctf-forensics ctf-misc ctf-malware", "binwalk -e ./file.bin; find _file.bin.extracted -type f", "files in a file", "system binwalk"},
	{"foremost", "ctf-forensics", "foremost -Q -i ./file.bin -o carved; ls -R carved", "files carved from an image or a dump", "system foremost"},
	{"tshark", "ctf-forensics ctf-misc", "tshark -r ./cap.pcap -q -z io,phs; tshark -r ./cap.pcap -q -z follow,tcp,ascii,0", "what is in a capture, and its first conversation; -Y http.request -T fields -e http.file_data picks fields, --export-objects http,DIR files", "system tshark"},
	{"exiftool", "ctf-forensics ctf-misc", "exiftool -a -G1 ./pic.jpg", "all metadata", "system libimage-exiftool-perl"},
	{"zsteg", "ctf-forensics ctf-misc", "zsteg -a ./pic.png | grep -a -E 'text:|file:'", "text and files in the low bits of a PNG or BMP", "see sudo gem install zsteg"},
	{"stegseek", "ctf-forensics ctf-misc", "stegseek --quiet ./pic.jpg ./words found.txt; cat found.txt", "what steghide hid in a JPEG or WAV, trying passwords from a list", "see https://github.com/RickdeJager/stegseek/releases"},
	{"steghide", "ctf-forensics ctf-misc", "steghide extract -sf ./pic.jpg -p orange -xf out.txt -f; cat out.txt", "the same with a known password; -p '' for none", "system steghide"},
	{"vol", "ctf-forensics", "vol -q -f ./mem.raw banners.Banners", "a memory image's system. Then windows.pslist, windows.cmdline, windows.filescan, linux.bash; other systems need symbols from the internet", "python volatility3"},
	{"zbarimg", "ctf-misc ctf-forensics", "zbarimg --quiet --raw ./qr.png", "a QR or bar code's text", "system zbar-tools"},
}

// kit: the recipes that go with a playbook, of programs that are here.
func kit(home, book string) string {
	ls := kitLines(home, book)
	if len(ls) == 0 {
		return ""
	}
	return "Installed here and tried in this sandbox, so call them as they stand, with your files' names:\n" + strings.Join(ls, "\n")
}

func kitLines(home, book string) (ls []string) {
	loose := looseTools(home, programFolders(home, known()))
	for _, k := range kits {
		if slices.Contains(strings.Fields(k.books), book) {
			if how := recipe(home, k.name, k.how, loose); how != "" {
				ls = append(ls, "- "+how+"\n  "+k.gives)
			}
		}
	}
	if len(ls) > 0 && slices.Contains([]string{"ctf-pwn", "ctf-reverse", "ctf-misc"}, book) {
		ls = append(ls, "- To type into a program while it runs (nc HOST PORT, gdb, a game): load \"jobs\", job_start with talk true, then job_send")
	}
	return ls
}

// filesKit: the recipes for the files of a CTF task, by what they are: few tasks name their category. serves: the task has a server.
func filesKit(home, dir string, serves bool) string {
	n, found := 0, map[string]bool{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || n > 200 {
			return filepath.SkipAll
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".") && p != dir {
			return filepath.SkipDir
		}
		if d.Type().IsRegular() {
			n++
			found[fileBook(p, serves)] = true
		}
		return nil
	})
	if found["ctf-web"] { // it hashes passwords
		delete(found, "ctf-crypto")
	}
	var ls, books []string
	for _, b := range []string{"ctf-pwn", "ctf-reverse", "ctf-crypto", "ctf-forensics"} {
		if !found[b] {
			continue
		}
		books = append(books, b)
		for _, l := range kitLines(home, b) {
			if !slices.Contains(ls, l) {
				ls = append(ls, l)
			}
		}
	}
	if len(ls) == 0 {
		return ""
	}
	return "Programs for these files. They are installed and were tried in this sandbox, so call them as they stand, with your files' names:\n" +
		strings.Join(ls, "\n") + "\nTechniques: load " + strings.Join(books, " or ")
}

var (
	cryptoRE = regexp.MustCompile(`getPrime|bytes_to_long|long_to_bytes|Crypto\.|from sage|random_prime|EllipticCurve|hashlib|\bpow\(|\bAES\b|\bxor\b`)
	webRE    = regexp.MustCompile(`(?i)\b(flask|django|fastapi|aiohttp)\b`)
	magics   = []struct{ start, book string }{
		{"\x7fELF", "ctf-reverse"}, {"MZ", "ctf-reverse"}, {"dex\n", "ctf-reverse"}, {"\x00asm", "ctf-reverse"},
		{"\xd4\xc3\xb2\xa1", "ctf-forensics"}, {"\xa1\xb2\xc3\xd4", "ctf-forensics"}, {"\x0a\x0d\x0d\x0a", "ctf-forensics"},
		{"\x89PNG", "ctf-forensics"}, {"\xff\xd8\xff", "ctf-forensics"}, {"RIFF", "ctf-forensics"}, {"GIF8", "ctf-forensics"},
	}
)

// fileBook: the CTF playbook a file is a case for; "" for none.
func fileBook(path string, serves bool) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 16<<10)
	k, _ := f.Read(b)
	head, ext := string(b[:k]), strings.ToLower(filepath.Ext(path))
	switch {
	case strings.HasPrefix(head, "\x7fELF") && serves: // a service whose program you get
		return "ctf-pwn"
	case slices.Contains([]string{".apk", ".jar", ".class", ".pyc"}, ext):
		return "ctf-reverse"
	case slices.Contains([]string{".raw", ".img", ".mem", ".vmem", ".dmp", ".dd"}, ext):
		return "ctf-forensics"
	case ext == ".py" && webRE.MatchString(head):
		return "ctf-web"
	case ext == ".sage" || slices.Contains([]string{".py", ".txt"}, ext) && cryptoRE.MatchString(head):
		return "ctf-crypto"
	}
	for _, m := range magics {
		if picture := m.start[0] == '\x89' || m.start[0] == '\xff' || m.start[0] == 'G'; strings.HasPrefix(head, m.start) && !(serves && picture) { // a web app's own pictures
			return m.book
		}
	}
	return ""
}

// kitsMissing: the recipes' programs that aren't here.
func kitsMissing(home string) (out []string) {
	loose := looseTools(home, programFolders(home, known()))
	for _, k := range kits {
		if recipe(home, k.name, k.how, loose) == "" {
			out = append(out, k.name)
		}
	}
	return out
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
	return strings.NewReplacer("{at}", at, "{jdk}", java, "{python}", python).Replace(how)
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
