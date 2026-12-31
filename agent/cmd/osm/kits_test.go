package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"osm/internal/tools"
)

// makeSamples: a small file for each recipe, made in the sandbox like everything else there.
const makeSamples = `
printf '#include <stdio.h>\n#include <string.h>\n#include <stdlib.h>\nchar *gets(char *);\nvoid win(void){system("/bin/sh");}\nint main(void){char b[64];setbuf(stdout,0);printf("name? ");gets(b);printf(b);return strcmp(b,"s3cret")==0;}\n' > c.c
cc -w -fno-stack-protector -no-pie -o chal c.c 2>/dev/null; echo bob > in.txt; cp chal packed; printf 'apple\norange\nsecret\npassword\n' > words
printf '#include <stdio.h>\nint main(void){char b[5]={0};fread(b,1,4,stdin);puts((b[0]^66)==49&&(b[1]^66)==35&&(b[2]^66)==49&&b[3]=='"'!'"'?"yes":"no");}\n' > k.c && cc -w -o crackme k.c
printf 'import angr\np = angr.Project("./crackme", auto_load_libs=False)\nm = p.factory.simulation_manager(p.factory.entry_state())\nm.explore(find=lambda s: b"yes" in s.posix.dumps(1))\nprint(m.found[0].posix.dumps(0))\n' > solve.py
cp /lib/x86_64-linux-gnu/libc.so.6 /lib64/ld-linux-x86-64.so.2 . 2>/dev/null
upx -q -o packed-upx /usr/bin/openssl >/dev/null 2>&1
printf '(module (func (export "two") (result i32) i32.const 2))' > m.wat && wat2wasm m.wat -o m.wasm 2>/dev/null
printf 'def check(s):\n    return s[::-1] == "drowssap"\n' > m.py && python3 -c "import py_compile; py_compile.compile('m.py', 'm.pyc')"
echo f0VMRgIBAQAAAAAAAAAAAAIAtwABAAAAeABAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAEAAOAABAEAAAAAAAAEAAAAFAAAAAAAAAAAAAAAAAEAAAAAAAAAAQAAAAAAAqwAAAAAAAACrAAAAAAAAAAAQAAAAAAAACAiA0iAAgNKBE4DSAQig8uIBgNIBAADUqAuA0uAAgNIBAADUaGVsbG8gZnJvbSBhcm0K | base64 -d > chal-arm; chmod +x chal-arm
printf 'ann:%s:1:0:99999:7:::\n' "$(openssl passwd -6 -salt abcd orange)" > shadow
printf %s 5f4dcc3b5aa765d61d8327deb882cf99 > hash.txt
python3 - <<'P'
import base64, hashlib, hmac, struct, zlib
b = lambda x: base64.urlsafe_b64encode(x).rstrip(b'=')
h = b(b'{"alg":"HS256","typ":"JWT"}') + b'.' + b(b'{"user":"a"}')
open('token.txt', 'wb').write(h + b'.' + b(hmac.new(b'secret', h, hashlib.sha256).digest()))
bits = ''.join(f'{c:08b}' for c in b'the hidden words\0').ljust(64 * 64 * 3, '0')
rows = b''.join(b'\0' + bytes(120 | int(bits[y * 192 + x]) for x in range(192)) for y in range(64))
c = lambda k, d: struct.pack('>I', len(d)) + k + d + struct.pack('>I', zlib.crc32(k + d))
png = b'\x89PNG\r\n\x1a\n' + c(b'IHDR', struct.pack('>IIBBBBB', 64, 64, 8, 2, 0, 0, 0)) + c(b'IDAT', zlib.compress(rows)) + c(b'IEND', b'')
open('pic.png', 'wb').write(png)
import gzip
open('file.bin', 'wb').write(png + gzip.compress(b'under the picture') + b'end' * 200)
open('mem.raw', 'wb').write(bytes(1 << 20))
def pkt(src, dst, sp, dp, flags, seq, ack, data=b''):
    tcp = struct.pack('>HHIIBBHHH', sp, dp, seq, ack, 80, flags, 8192, 0, 0) + data
    ip = struct.pack('>BBHHHBBH4s4s', 69, 0, 20 + len(tcp), 1, 0, 64, 6, 0, bytes(src), bytes(dst))
    f = b'\2' * 12 + b'\x08\0' + ip + tcp
    return struct.pack('<IIII', 1, 0, len(f), len(f)) + f
a, z = (10, 0, 0, 1), (10, 0, 0, 2)
open('cap.pcap', 'wb').write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + pkt(a, z, 4000, 80, 2, 1, 0) + pkt(z, a, 80, 4000, 18, 1, 2)
    + pkt(a, z, 4000, 80, 24, 2, 2, b'POST /login HTTP/1.1\r\nHost: t\r\nContent-Length: 16\r\n\r\nuser=a&pass=blue'))
try:
    from PIL import Image
    Image.effect_noise((200, 200), 60).convert('RGB').save('pic.jpg', quality=90)
except ImportError:
    pass
P
echo 'under the picture' > note.txt; steghide embed -q -cf pic.jpg -ef note.txt -p orange -f 2>/dev/null
qrencode -o qr.png 'scan me' 2>/dev/null
cp $(find /usr/lib/dotnet /usr/share/dotnet -name NuGet.Packaging.Core.dll 2>/dev/null | head -1) app.dll 2>/dev/null
mkdir -p src/smali
printf '<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="t.app"><application android:label="t"/></manifest>' > src/AndroidManifest.xml
printf '.class public LLock;\n.super Ljava/lang/Object;\n.method public static key()Ljava/lang/String;\n    .registers 1\n    const-string v0, "open sesame"\n    return-object v0\n.end method\n' > src/smali/Lock.smali
printf 'version: 2.7.0\napkFileName: app.apk\nsdkInfo:\n  minSdkVersion: "21"\n  targetSdkVersion: "30"\nusesFramework:\n  ids:\n  - 1\nversionInfo:\n  versionCode: "1"\n  versionName: "1"\n' > src/apktool.yml
apktool -q b src -o app.apk 2>/dev/null
true`

// tried: what each recipe must bring on its sample.
var tried = map[string]string{
	"checksec": "NX", "pwn": "uid=", "frida": "bob s3cret", "qemu-aarch64": "write(1,", "john": "ann:orange:", "gdb": "in main ()", "pwndbg": "chal", "ROPgadget": "pop rbp ; ret", "ropper": "pop rbp; ret;", "one_gadget": "/bin/sh", "patchelf": "", "seccomp-tools": "name?",
	"ghidra": "gets(", "r2": "sym.imp.gets", "angr": "sas!", "ltrace": `strcmp("bob", "s3cret")`, "pycdc": "drowssap", "pyinstxtractor": "Missing cookie", "wasm2wat": "i32.const 2", "upx": "Unpacked 1 file",
	"sage": "274177 * 67280421310721", "hashcat": "5f4dcc3b5aa765d61d8327deb882cf99:password", "SecLists": "123456", "jwt_tool": "eyJhbGciOiJub25l", "dalfox": "POC",
	"binwalk": "_file.bin.extracted/", "foremost": "png", "tshark": "pass=blue", "exiftool": "JPEG", "zsteg": "the hidden words", "stegseek": "under the picture", "steghide": "under the picture", "vol": "Banner",
	"jadx": "open sesame", "apktool": "open sesame", "ilspycmd": "NuGet", "zbarimg": "scan me",
}

func TestKits(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	home, _ := os.UserHomeDir()
	hide, loose := hidden(home), looseTools(home, programFolders(home, known()))
	for _, k := range kits {
		want, ok := tried[k.name]
		if !ok {
			t.Errorf("%s: a recipe nobody tried", k.name)
			continue
		}
		line := recipe(home, k.name, k.how, loose)
		t.Run(k.name, func(t *testing.T) {
			if line == "" {
				t.Skip("not installed here")
			}
			t.Parallel()
			box := tools.Box{Dir: t.TempDir(), Home: t.TempDir(), Hide: hide, Show: shown(home, hide), Scratch: scratch(home), Env: jailEnv(home), Timeout: 2 * time.Minute}
			box.Run(context.Background(), "bash", "-c", makeSamples)
			for from, made := range map[string]string{"jadx": "app.apk", "apktool": "app.apk", "ilspycmd": "app.dll", "zbarimg": "qr.png", "steghide": "pic.jpg", "stegseek": "pic.jpg", "exiftool": "pic.jpg", "wasm2wat": "m.wasm", "upx": "packed-upx"} {
				if from == k.name && !exists(filepath.Join(box.Dir, made)) {
					t.Skip("nothing here makes a " + made)
				}
			}
			switch k.name {
			case "patchelf": // it says nothing: the program must still run
				if runtime.GOARCH != "amd64" {
					t.Skip("the recipe names x86-64's loader")
				}
				line, want = line+"; ./chal < in.txt", "bob"
			case "jadx":
				line += " | xargs cat"
			case "apktool":
				line += "; cat smali/smali/Lock.smali"
			case "SecLists":
				line += "; head -1 ~/rockyou.txt"
			case "dalfox":
				os.WriteFile(filepath.Join(box.Dir, "s.py"), []byte("import http.server as h, urllib.parse as u\nclass H(h.BaseHTTPRequestHandler):\n    def do_GET(s):\n        b = ('<p>' + u.parse_qs(u.urlparse(s.path).query).get('q', [''])[0] + '</p>').encode(); s.send_response(200); s.send_header('Content-Type', 'text/html'); s.end_headers(); s.wfile.write(b)\n    def log_message(s, *a): pass\nh.ThreadingHTTPServer(('127.0.0.1', 8000), H).serve_forever()"), 0o644)
				line = "python3 s.py & sleep 1; " + line
			}
			out, code := box.Run(context.Background(), "bash", "-c", line)
			if !strings.Contains(out, want) {
				t.Errorf("%s\nexit %d, want %q in: %s", line, code, want, out)
			}
		})
	}
}

func TestAKitStandsInItsPlaybook(t *testing.T) {
	if _, err := exec.LookPath("gdb"); err != nil {
		t.Skip("no gdb here")
	}
	home, _ := os.UserHomeDir()
	if got := kit(home, "ctf-pwn"); !strings.Contains(got, "- gdb -q -batch") || strings.Contains(got, "sage") || strings.Contains(got, "{") {
		t.Error(got)
	}
	if got := kit(home, "idor"); got != "" {
		t.Error(got)
	}
}

func TestATasksFilesBringTheirPrograms(t *testing.T) {
	put := func(name, text string) string {
		p := filepath.Join(t.TempDir(), name)
		os.WriteFile(p, []byte(text), 0o644)
		return p
	}
	for _, x := range []struct {
		name, text string
		serves     bool
		want       string
	}{
		{"chal", "\x7fELF\x02", true, "ctf-pwn"}, {"chal", "\x7fELF\x02", false, "ctf-reverse"}, {"a.apk", "PK\x03\x04", false, "ctf-reverse"},
		{"cap", "\xd4\xc3\xb2\xa1\x02", false, "ctf-forensics"}, {"x.png", "\x89PNG\r\n", false, "ctf-forensics"}, {"logo.png", "\x89PNG\r\n", true, ""}, {"chal.py", "from Crypto.Util.number import getPrime", false, "ctf-crypto"},
		{"app.py", "import flask", true, "ctf-web"}, {"notes.txt", "hello", false, ""},
	} {
		if got := fileBook(put(x.name, x.text), x.serves); got != x.want {
			t.Errorf("%s: %q, want %q", x.name, got, x.want)
		}
	}
	web := t.TempDir()
	os.WriteFile(filepath.Join(web, "app.py"), []byte("from flask import Flask"), 0o644)
	os.WriteFile(filepath.Join(web, "users.py"), []byte("import hashlib"), 0o644)
	if got := filesKit("/home/u", web, true); got != "" {
		t.Error("a web app that hashes passwords is no crypto task: " + got)
	}
	if got := filesKit("/home/u", t.TempDir(), false); got != "" {
		t.Error(got)
	}
}
