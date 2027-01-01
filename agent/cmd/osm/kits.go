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
// from: how /ctf-tools gets it: a system package, a Python program or package, a Go module, or "home": see homeTools.
// Without how, it is for the user: it needs the internet, which commands of the model don't have.
var kits = []struct{ name, books, how, gives, from string }{
	{"checksec", "ctf-pwn", "checksec --file=./chal", "the protections", "pip pwntools capstone<6"},
	{"gdb", "ctf-pwn ctf-reverse", "gdb -q -batch -nx -ex 'break gets' -ex run -ex bt -ex 'info registers' -ex 'x/8gx $rsp' ./chal < in.txt", "state at a breakpoint", "system gdb"},
	{"pwndbg", "ctf-pwn", "{pwndbg} -q -batch -nx -ex 'break gets' -ex run -ex vmmap -ex 'telescope $rsp 8' ./chal < in.txt", "the same with pwndbg: also heap, bins, canary, got", "home"},
	{"pwn", "ctf-pwn", "python3 -c \"from pwn import *; context.binary = e = ELF('./chal', checksec=False); p = process('./chal'); p.sendlineafter(b'name? ', b'A' * 72 + p64(ROP(e).find_gadget(['ret'])[0]) + p64(e.sym.win)); p.recvuntil(b'A'); p.sendline(b'id'); print(p.recvall(timeout=2))\"", "pwntools: the parts of an exploit script; the lone ret aligns the stack, and without recvuntil the program could read the shell's input too. remote(HOST, PORT) instead of process, fmtstr_payload, shellcraft; pwn cyclic 200 > in.txt, then pwn cyclic -l 0x6161616c is the offset", "pip pwntools capstone<6"},
	{"ROPgadget", "ctf-pwn", "ROPgadget --binary ./chal > gadgets.txt; grep -E ' : pop r[a-z0-9]+ ; ret$' gadgets.txt", "gadgets", "pip ROPGadget capstone<6"},
	{"ropper", "ctf-pwn", "ropper --nocolor -f ./chal --search 'pop r?p' 2>/dev/null", "gadgets by pattern", "python ropper"},
	{"one_gadget", "ctf-pwn", "one_gadget ./libc.so.6", "addresses in a libc that give a shell, with their conditions", "home"},
	{"patchelf", "ctf-pwn", "patchelf --set-interpreter $PWD/ld-linux-x86-64.so.2 --set-rpath $PWD ./chal", "runs it with the libc of the challenge", "system patchelf"},
	{"seccomp-tools", "ctf-pwn", "seccomp-tools dump ./chal < /dev/null", "its seccomp filter", "home"},
	{"ghidra", "ctf-reverse ctf-pwn ctf-malware malware-triage patch-diff", "JAVA_HOME={jdk} {at} /tmp p -import ./chal -scriptPath $HOME -postScript Decompile.java main 2>/dev/null | sed -n '/^\\/\\/ /,/^}/p'", "C code of the functions named (name or 0xaddress); without names of all its own", "home"},
	{"r2", "ctf-reverse ctf-pwn ctf-malware malware-triage firmware", "r2 -q -e scr.color=0 -c 'aaa; afl; pdf @ main' ./chal 2>/dev/null", "functions, and one of them as assembly; izz: strings, axt @ ADDRESS: who uses it", "system radare2"},
	{"angr", "ctf-reverse", "{python} solve.py", "angr and z3 are in this Python only: import angr, angr.claripy, z3. Give a script a limit: timeout 100", "python angr"},
	{"frida", "ctf-reverse", `echo "Interceptor.attach(Module.getGlobalExportByName('strcmp'), {onEnter(a) { console.log(a[0].readCString(), a[1].readCString()) }})" > hook.js; (cat in.txt; sleep 2) | timeout 20 frida -q -f ./chal -l hook.js -t 3`, "calls while it runs, with their arguments; with -e instead of -l the program would start before the hook is in place, and without the sleep a short one ends before frida shows them; onLeave(r) { r.replace(0) } changes what one returns", "python frida-tools"},
	{"qemu-aarch64", "ctf-reverse ctf-pwn", "qemu-aarch64 -strace ./chal-arm < in.txt", "only for a program of another processor, also qemu-arm, qemu-mips and so on. -L DIR: where its libraries are; -g 1234 waits for gdb-multiarch", "system qemu-user"},
	{"ltrace", "ctf-reverse ctf-pwn ctf-malware", "ltrace ./chal < in.txt", "library calls with their arguments, such as what strcmp compares with", "system ltrace"},
	{"jadx", "ctf-reverse android", "jadx -q -d out ./app.apk; find out -name '*.java'", "Java code of an .apk, .dex, .jar or .class", "home"},
	{"apktool", "ctf-reverse android", "apktool -q d -f -o smali ./app.apk", "an app's manifest, resources and smali", "system apktool"},
	{"ilspycmd", "ctf-reverse ctf-malware malware-triage desktop-apps", "ilspycmd ./app.dll", "C# code of a .NET program", "home"},
	{"pycdc", "ctf-reverse ctf-malware malware-triage", "pycdc ./m.pyc", "Python code of a .pyc", "home"},
	{"pyinstxtractor", "ctf-reverse ctf-malware malware-triage", "python3 {at} ./packed", "the .pyc files in a program made with PyInstaller", "home"},
	{"wasm2wat", "ctf-reverse", "wasm2wat ./m.wasm", "WebAssembly as text", "system wabt"},
	{"upx", "ctf-reverse ctf-malware malware-triage", "upx -q -d -o unpacked ./packed-upx", "the program before UPX packed it", "system upx-ucl"},
	{"sage", "ctf-crypto", "sage -c 'print(factor(2^64+1))'", "SageMath: also sage FILE.sage, for lattices (LLL), curves, polynomials, CRT, discrete logs", "home"},
	{"hashcat", "ctf-crypto ctf-web jwt password-cracking", "hashcat -m 0 -a 0 --potfile-disable --quiet ./hash.txt ./words", "HASH:PASSWORD. -m 0 MD5, 100 SHA1, 1400 SHA256, 1800 sha512crypt, 3200 bcrypt, 16500 JWT. Only the processor is there, so big lists belong in a job", "system hashcat"},
	{"john", "ctf-crypto ctf-forensics password-cracking", "john --format=crypt --wordlist=./words ./shadow 2>/dev/null; john --show ./shadow", "passwords of a shadow file", "system john"},
	{"SecLists", "ctf-crypto ctf-web ctf-forensics jwt password-cracking", "tar xOf {at}/Passwords/Leaked-Databases/rockyou.txt.tar.gz > ~/rockyou.txt", "the rockyou list; more lists stand beside its folder", "home"},
	{"jwt_tool", "jwt ctf-web", "T=$(cat ./token.txt); jwt_tool -b $T >/dev/null; jwt_tool -b $T -X a", "forged tokens: a is alg none; -X k -pk public.pem confuses keys. The first call only writes its settings", "home"},
	{"dalfox", "xss ctf-web", "dalfox url 'http://127.0.0.1:8000/?q=1' --silence --no-color", "reflected XSS; confirm it with prove_xss", "go github.com/hahwul/dalfox/v2"},
	{"binwalk", "ctf-forensics ctf-misc ctf-malware firmware", "binwalk -e ./file.bin; find _file.bin.extracted -type f", "files in a file", "system binwalk"},
	{"foremost", "ctf-forensics", "foremost -Q -i ./file.bin -o carved; ls -R carved", "files carved from an image or a dump", "system foremost"},
	{"tshark", "ctf-forensics ctf-misc ctf-malware packet-capture wifi", "tshark -r ./cap.pcap -q -z io,phs; tshark -r ./cap.pcap -q -z follow,tcp,ascii,0", "what is in a capture, and its first conversation; -Y http.request -T fields -e http.file_data picks fields, --export-objects http,DIR files", "system tshark"},
	{"exiftool", "ctf-forensics ctf-misc ctf-osint", "exiftool -a -G1 ./pic.jpg", "all metadata", "system libimage-exiftool-perl"},
	{"zsteg", "ctf-forensics ctf-misc", "zsteg -a ./pic.png | grep -a -E 'text:|file:'", "text and files in the low bits of a PNG or BMP", "home"},
	{"stegseek", "ctf-forensics ctf-misc", "stegseek --quiet ./pic.jpg ./words found.txt; cat found.txt", "what steghide hid in a JPEG or WAV, trying passwords from a list", "system stegseek"},
	{"steghide", "ctf-forensics ctf-misc", "steghide extract -sf ./pic.jpg -p orange -xf out.txt -f; cat out.txt", "the same with a known password; -p '' for none", "system steghide"},
	{"vol", "ctf-forensics ctf-malware incident-response", "vol -q -f ./mem.raw banners.Banners", "a memory image's system. Then windows.pslist, windows.cmdline, windows.filescan, linux.bash; other systems need symbols from the internet", "python volatility3"},
	{"zbarimg", "ctf-misc ctf-forensics", "zbarimg --quiet --raw ./qr.png", "a QR or bar code's text", "system zbar-tools"},
	{"objdump", "ctf-pwn ctf-reverse ctf-malware", "objdump -d --no-show-raw-insn --disassemble=main ./chal", "one function as assembly; -M intel for Intel's syntax, -s -j .rodata for the constants", "system binutils"},
	{"strace", "ctf-pwn ctf-reverse ctf-malware", "strace -f -e trace=read,write,openat ./chal < in.txt", "system calls with their arguments", "system strace"},
	{"gdb-multiarch", "ctf-pwn", "qemu-aarch64 -g 1234 ./chal-arm < in.txt & sleep 1; gdb-multiarch -q -batch -nx -ex 'target remote :1234' -ex 'info registers pc' ./chal-arm", "gdb for a program of another processor", "system gdb-multiarch"},
	{"qemu-system-x86_64", "ctf-pwn", "timeout 60 qemu-system-x86_64 -nographic -no-reboot -m 256 -drive file=./boot.img,format=raw", "a machine that starts from a disk image. For a kernel task instead of -drive: -kernel ./bzImage -initrd ./initramfs.cpio.gz -append 'console=ttyS0'; -s waits for gdb at :1234", "system qemu-system-x86"},
	{"RsaCtfTool", "ctf-crypto", "timeout 100 RsaCtfTool -n 90581 -e 17993 --private --attack wiener", "the private key of a weak RSA key. --publickey ./key.pem --decryptfile ./flag.enc for files; more attacks: fermat, smallq, boneh_durfee, hastads, common_factors (factordb needs the internet)", "python git+https://github.com/RsaCtfTool/RsaCtfTool@0f7bb57fdde4c305334f8280ca39974eeaf3404c"},
	{"crypto-attacks", "ctf-crypto", "PYTHONPATH={at} sage -c 'from attacks.rsa.wiener_attack import attack; print(attack(90581, 17993))'", "finished attacks to import (RSA, ECC, lattices, Coppersmith, AES modes, PRNGs): ls {at}/attacks/*, each file says what it takes", "home"},
	{"ctf-python", "ctf-crypto ctf-forensics ctf-misc ctf-malware ctf-reverse ctf-web ctf-osint ctf-pwn", "ctf-python script.py", "a Python with these to import, which python3 may lack. Crypto: Crypto (pycryptodome), gmpy2, sympy, z3, fpylll, py_ecc, ecdsa, hashpumpy. Files: PIL, cv2, numpy, scipy, sklearn, librosa, matplotlib, stegano, Evtx, bson, brotli, heatshrink2, segno. Programs: pwn, capstone, keystone, unicorn, lief, elftools, pefile, yara, r2pipe, uncompyle6, dissect.cobaltstrike. Network: scapy, dns, dnslib, impacket, requests, httpx. Also exrex", "home"},
	{"qltool", "ctf-reverse", "{python} emulate.py", "Qiling is in this Python only: it emulates a program of another system or processor, with hooks: from qiling import Qiling; ql = Qiling(['./chal-arm'], '/'); ql.run()", "python qiling"},
	{"flask-unsign", "ctf-web", "flask-unsign --unsign --cookie \"$(cat ./cookie.txt)\" --wordlist ./words --no-literal-eval", "the secret of a Flask session cookie; --decode shows what is in one, --sign --cookie \"{'admin': True}\" --secret KEY makes one", "python flask-unsign"},
	{"ysoserial", "ctf-web", "java --add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.trax=ALL-UNNAMED --add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.runtime=ALL-UNNAMED --add-opens=java.base/java.util=ALL-UNNAMED --add-opens=java.base/java.net=ALL-UNNAMED -jar {at} CommonsCollections6 'id' 2>/dev/null | base64 -w0", "a serialized Java object that runs a command where it is read; without arguments it lists the chains", "home"},
	{"PayloadsAllTheThings", "ctf-web", "grep -rhoE '[{][{].{3,70}' '{at}/Server Side Template Injection' | head -40", "payloads to look up, a folder for each kind of bug: ls {at}", "home"},
	{"fls", "ctf-forensics incident-response", "fls -r -p ./disk.img; icat ./disk.img 12", "Sleuth Kit: files of a disk image, deleted ones with *, and the content of one by its number. With partitions: mmls ./disk.img, then -o START for both", "system sleuthkit"},
	{"testdisk", "ctf-forensics", "testdisk /list ./boot.img", "the partitions of an image", "system testdisk"},
	{"pcapfix", "ctf-forensics", "pcapfix ./broken.pcap", "fixed_broken.pcap, from a capture other programs refuse", "system pcapfix"},
	{"pngcheck", "ctf-forensics ctf-misc", "pngcheck -v ./pic.png", "the parts of a PNG, wrong checksums and data after its end", "system pngcheck"},
	{"ffmpeg", "ctf-forensics ctf-misc", "ffprobe -v error -show_streams ./tone.wav; ffmpeg -v error -y -i ./tone.wav -lavfi showspectrumpic=s=1024x512 spectrum.png", "what is in a sound or video file, and its spectrogram; -i ./film.mp4 frame%04d.png takes the frames apart", "system ffmpeg"},
	{"convert", "ctf-forensics ctf-misc ctf-osint", "convert ./pic.png -channel R -separate -auto-level red.png; identify red.png", "ImageMagick: one color of a picture, made visible. convert a.png b.png -evaluate-sequence xor out.png compares two", "system imagemagick"},
	{"tesseract", "ctf-misc ctf-forensics ctf-osint", "tesseract ./text.png - 2>/dev/null", "the text in a picture", "system tesseract-ocr"},
	{"qrencode", "ctf-misc", "qrencode -o code.png 'text'", "a QR code", "system qrencode"},
	{"olevba", "ctf-malware ctf-forensics malware-triage phishing-mail", "olevba ./macro.vba", "the macros of an Office file (.doc, .docm, .xls) and what is suspicious in them; oleid, rtfobj and mraptor stand beside it", "python oletools"},
	{"ctf-torch", "ctf-ai-ml", "ctf-torch model.py", "a Python with torch (processor only), transformers, safetensors, sklearn, scipy, PIL and numpy: torch.load('./model.pt', weights_only=True)", "home"},
	{"gitleaks", "source-review insecure-source-code-management infrastructure-code", "gitleaks dir --no-banner --redact=70 -v .", "keys and passwords in a folder's files, most of each one hidden; gitleaks git for a repository's whole history", "go github.com/zricethezav/gitleaks/v8"},
	{"nxc", "active-directory lateral-movement network-services ad-certificates", "nxc smb HOST -u USER -p PASS --shares", "a Windows or Samba host: name, signing, and which shares the account may read or write (it writes nothing for that). Also nxc ldap, winrm, mssql, ssh, rdp", "python git+https://github.com/Pennyw0rth/NetExec@v1.6.0"},
	{"DumpNTLMInfo.py", "active-directory lateral-movement network-services", "DumpNTLMInfo.py HOST", "Impacket: a Windows host's name, domain and version, without a login. Its other programs are here too, but weren't tried: GetUserSPNs.py, GetNPUsers.py, dacledit.py, findDelegation.py, smbclient.py", "python impacket"},
	{"certipy", "ad-certificates", "certipy cert -pfx ./user.pfx -nokey", "the certificate in a .pfx. For a domain (not tried here): certipy find -u USER@DOMAIN -p PASS -dc-ip DC -vulnerable -stdout", "python certipy-ad"},
	{"sigma", "detection-rules log-hunting windows-logs", "sigma match -e ./events.jsonl --product windows --category process_creation ./rule.yml", "which events a Sigma rule hits; sigma check FILE looks for mistakes. convert needs a plugin that the user installs: sigma plugin install splunk", "python sigma-cli"},
	{"yara", "detection-rules malware-triage ctf-malware", "yara -s ./rule.yar ./sample.bin", "which YARA rules hit a file, and where; -r for a folder", "system yara"},
	{"bandit", "source-review python-web", "bandit -q -r ./code -f txt", "risky calls in Python code, as places to read; most are no bugs", "python bandit"},
	{"sipvicious_svmap", "voip", "sipvicious_svmap HOST", "what answers SIP there; rings nothing. sipvicious_svwar -m REGISTER -e100-120 HOST: which numbers exist", "python sipvicious"},
	{"whois", "ctf-osint", "", "who owns a domain or address", "system whois"},
	{"dig", "ctf-osint", "", "DNS records", "system dnsutils"},
	{"shodan", "ctf-osint", "", "Shodan's search, with your key", "python shodan"},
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
				ls = append(ls, "- "+how+"\n  "+strings.ReplaceAll(k.gives, "{at}", loose[k.name]))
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
		if recipe(home, k.name, k.how, loose) == "" && (k.how != "" || !has(k.name)) {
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
	if strings.HasPrefix(at, "/snap/") { // snaps can't run in the sandbox
		return ""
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
	pwndbg := at // its own gdb, or a clone for the system's
	if strings.HasSuffix(at, ".py") {
		pwndbg = "gdb -x " + at
	}
	return strings.NewReplacer("{pwndbg}", pwndbg, "{at}", at, "{jdk}", java, "{python}", python).Replace(how)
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
