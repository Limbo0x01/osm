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
mkdir -p conf; printf 'aws_key = "AK''IAQ3EGSZPLWMNTVB7R"\n' > conf/old.ini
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
cap = open('cap.pcap', 'rb').read()
open('broken.pcap', 'wb').write(b'\0\0\0\0' + cap[4:])
import math, wave
w = wave.open('tone.wav', 'wb'); w.setparams((1, 2, 8000, 0, 'NONE', '')); w.writeframes(b''.join(struct.pack('<h', int(9000 * math.sin(i / 3))) for i in range(8000))); w.close()
s = b(b'{"admin":false}') + b'.' + b(struct.pack('>I', 1700000000))
k = hmac.new(b'secret', b'cookie-session', hashlib.sha1).digest()
open('cookie.txt', 'wb').write(s + b'.' + b(hmac.new(k, s, hashlib.sha1).digest()))
open('macro.vba', 'w').write('Attribute VB_Name = "M"\nSub AutoOpen()\n  Shell "calc.exe"\nEnd Sub\n')
boot = bytes.fromhex('31c08ed8be1a7cbaf803ac84c07403eeebf8ba0406b80020eff4') + b'booted fine\r\n\0'
part = struct.pack('<B3sB3sII', 128, b'\1\1\0', 131, b'\5\5\5', 2048, 2048)
open('boot.img', 'wb').write(boot.ljust(446, b'\0') + part.ljust(64, b'\0') + b'\x55\xaa' + bytes(4096 * 512))
open('emulate.py', 'w').write("from qiling import Qiling\nql = Qiling(['./chal-arm'], '/')\nql.run()\n")
open('script.py', 'w').write('import importlib\nfor m in "pwn Crypto z3 sympy gmpy2 hashpumpy fpylll py_ecc ecdsa requests httpx yara pefile capstone r2pipe keystone unicorn elftools scapy PIL numpy matplotlib shodan uncompyle6 lief dns dnslib segno dissect.cobaltstrike Evtx scipy librosa sklearn cv2 bson impacket brotli exrex stegano heatshrink2".split():\n    importlib.import_module(m)\nprint("all there")\n')
import json, os
json.dump({"ParentImage": "C:\\WINWORD.EXE", "Image": "C:\\powershell.exe"}, open('events.jsonl', 'w'))
open('rule.yml', 'w').write('title: Office starts PowerShell\nid: 0b3a3d4e-6c0f-4c3e-9a51-0f6f2f6f7a10\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    ParentImage|endswith: \\winword.exe\n    Image|endswith: \\powershell.exe\n  condition: s\nlevel: high\n')
open('rule.yar', 'w').write('rule Loader { strings: $a = "cfg decrypt failed" condition: uint16(0) == 0x5A4D and $a }\n')
open('sample.bin', 'wb').write(b'MZ' + bytes(50) + b'cfg decrypt failed')
os.mkdir('code'); open('code/a.py', 'w').write('import subprocess\ndef f(x):\n    subprocess.call("ls " + x, shell=True)\n')
open('sip.py', 'w').write("import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 5060))\nwhile 1:\n    d, a = s.recvfrom(4096); h = [l for l in d.decode().split('\\r\\n') if l.split(':')[0].lower() in ('via', 'from', 'to', 'call-id', 'cseq')]\n    s.sendto('\\r\\n'.join(['SIP/2.0 200 OK'] + h + ['User-Agent: TestPBX', 'Content-Length: 0', '', '']).encode(), a)\n")
open('model.py', 'w').write('import torch, transformers, safetensors, sklearn, scipy, PIL, numpy\nprint("sum", int(torch.ones(6).sum()))\n')
try:
    from PIL import Image
    Image.effect_noise((200, 200), 60).convert('RGB').save('pic.jpg', quality=90)
except ImportError:
    pass
P
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj /CN=ann -days 9 2>/dev/null; openssl pkcs12 -export -inkey k.pem -in c.pem -passout pass: -out user.pfx 2>/dev/null
echo 'under the picture' > note.txt; steghide embed -q -cf pic.jpg -ef note.txt -p orange -f 2>/dev/null
qrencode -o qr.png 'scan me' 2>/dev/null
mkdir -p files && echo hi > files/secret.txt && PATH=$PATH:/usr/sbin:/sbin mke2fs -q -d files disk.img 512k 2>/dev/null
convert -background white -fill black -pointsize 48 label:'HELLO THERE' text.png 2>/dev/null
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
	"gitleaks": "aws-access-token", "sage": "274177 * 67280421310721", "hashcat": "5f4dcc3b5aa765d61d8327deb882cf99:password", "SecLists": "123456", "jwt_tool": "eyJhbGciOiJub25l", "dalfox": "POC",
	"binwalk": "_file.bin.extracted/", "foremost": "png", "tshark": "pass=blue", "exiftool": "JPEG", "zsteg": "the hidden words", "stegseek": "under the picture", "steghide": "under the picture", "vol": "Banner",
	"jadx": "open sesame", "apktool": "open sesame", "ilspycmd": "NuGet", "zbarimg": "scan me",
	"objdump": "gets", "strace": `read(0, "bob`, "gdb-multiarch": "pc  ", "qemu-system-x86_64": "booted fine", "RsaCtfTool": "BEGIN RSA PRIVATE KEY", "crypto-attacks": "(239, 379, 5)", "ctf-python": "all there", "qltool": "hello from arm",
	"flask-unsign": "secret", "ysoserial": "rO0AB", "PayloadsAllTheThings": "{{", "fls": "secret.txt", "testdisk": "Linux", "pcapfix": "", "pngcheck": "IHDR", "ffmpeg": "codec_name=pcm_s16le", "convert": "red.png PNG 64x64",
	"tesseract": "HELLO", "qrencode": "", "olevba": "AutoOpen", "ctf-torch": "sum 6",
	"nxc": "PUB", "DumpNTLMInfo.py": "SMB", "certipy": "BEGIN CERTIFICATE", "sigma": "1 match of 1 rule", "yara": "cfg decrypt failed", "bandit": "shell=True", "sipvicious_svmap": "TestPBX",
}

func TestKits(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	home, _ := os.UserHomeDir()
	hide, loose := hidden(home), looseTools(home, programFolders(home, known()))
	for _, k := range kits {
		if k.how == "" { // for the user: the sandbox has no internet
			continue
		}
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
			for from, made := range map[string]string{"jadx": "app.apk", "apktool": "app.apk", "ilspycmd": "app.dll", "zbarimg": "qr.png", "steghide": "pic.jpg", "stegseek": "pic.jpg", "exiftool": "pic.jpg", "wasm2wat": "m.wasm", "upx": "packed-upx", "fls": "disk.img", "tesseract": "text.png", "gdb": "chal", "objdump": "chal", "strace": "chal"} {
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
			case "pcapfix":
				line, want = line+"; ls", "fixed_broken.pcap"
			case "qrencode":
				line, want = line+"; ls", "code.png"
			case "nxc", "DumpNTLMInfo.py": // against Impacket's own server
				if _, err := exec.LookPath("smbserver.py"); err != nil {
					t.Skip("no smbserver.py here")
				}
				line = "mkdir share; smbserver.py -smb2support -port 4450 -ip 127.0.0.1 -username u -password p pub share >/dev/null 2>&1 & sleep 5; " +
					strings.NewReplacer("smb HOST", "smb 127.0.0.1 --port 4450", "Info.py HOST", "Info.py 127.0.0.1 -port 4450", "USER", "u", "PASS", "p").Replace(line)
			case "sipvicious_svmap":
				line = "python3 sip.py & sleep 1; " + strings.Replace(line, "HOST", "127.0.0.1", 1)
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
