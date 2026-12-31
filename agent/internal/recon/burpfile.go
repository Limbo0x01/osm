package recon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// A project file of Burp Suite (.burp), as far as reading files of version 00d4 showed it (written in 2025 and 2026);
// PortSwigger doesn't publish it. Empty files of version 00e4 are built the same, items of that version were not seen.
// All numbers are big-endian, and an object is named by its place in the file (8 bytes).
//
//	head, 0x48 bytes:  66 85 82 80 | 00 00 00 01 | 80 "Ryt" | version twice (2 bytes each) | 4 bytes that differ per file
//	                   0x28 a first root | 0x30 a limit | 0x38 the bytes in use, zeros follow | 0x40 the root of the project
//	record:            00 00 | flags | n | n × (field number, place in the record: 2 bytes) | the values
//	                   A value is as long as the gap to the next one: 1, 2, 4 or 8 bytes, or the place of another object.
//	array:             bytes in all (4) | n (4) | n × (1 byte: raw bytes, 2: text in UTF-16, 8: places)
//	text:              record {0: array of UTF-16}
//	service:           record {0: text of the host, 1: port (4), 2: TLS (1), …}
//	issue:             record of 18 fields {1: service, 2: path as bytes, 6: severity (1 Information, 2 Low, 3 Medium; 4 was
//	                   not seen and is taken as High), 7: confidence (1 tentative to 3 certain), 15: the kind, Burp's number}
//	item:              a record that names a service and an array of bytes that starts with a request line, as the ones
//	                   of the site map (14 fields) and of the proxy history (34 fields) do; the response is its next array
//
// What a field number means is Burp's own and moves between versions, so the reader goes by these shapes and not by
// numbers: it reads every record there is, also one of an item the user deleted, if Burp has not reused its bytes.
const (
	burpHead  = 0x48
	burpMagic = "\x66\x85\x82\x80\x00\x00\x00\x01\x80Ryt"
)

// BurpUsed says whether head starts a project file of Burp, and how many of its bytes are in use: the rest are zeros.
func BurpUsed(head []byte) (int64, bool) {
	if len(head) < burpHead || string(head[:len(burpMagic)]) != burpMagic {
		return 0, false
	}
	n := int64(binary.BigEndian.Uint64(head[0x38:]))
	return n, n >= burpHead
}

// burpProject reads objects of a project file; every place is checked, the file may be anybody's.
type burpProject struct {
	d    []byte
	svc  map[uint64]string // place of a record -> "https://host", "" for none
	work int               // bytes of arrays looked at: a file made to keep the reader busy is given up
}

// field is one value of a record: its place in the file and its length.
type field struct{ at, n uint64 }

// record gives the values of the record at o, nil if there is none.
func (f *burpProject) record(o uint64) []field {
	d := f.d
	if o+7 > uint64(len(d)) || d[o] != 0 || d[o+1] != 0 || d[o+3] == 0 {
		return nil
	}
	n := uint64(d[o+3])
	if uint64(d[o+5])<<8|uint64(d[o+6]) != 4+3*n || o+4+3*n+8 > uint64(len(d)) {
		return nil
	}
	fs, last := make([]field, n), uint64(0)
	for i := range fs {
		at := uint64(d[o+5+3*uint64(i)])<<8 | uint64(d[o+6+3*uint64(i)])
		if at <= last || o+at+8 > uint64(len(d)) {
			return nil
		}
		if i > 0 {
			fs[i-1].n = at - last
		}
		fs[i], last = field{o + at, 8}, at // the last one: nothing says how long, 8 are there
	}
	return fs
}

// ref gives the place a value names, 0 if it is no place in the file.
func (f *burpProject) ref(v field) uint64 {
	if v.n < 8 {
		return 0
	}
	p := binary.BigEndian.Uint64(f.d[v.at:])
	if p < burpHead || p > uint64(len(f.d))-8 { // p+8 could start at 0 again
		return 0
	}
	return p
}

// array gives the first bytes (up to most) of the array at o whose parts are size bytes long, nil if there is none.
func (f *burpProject) array(o, size, most uint64) []byte {
	all, n := uint64(binary.BigEndian.Uint32(f.d[o:])), uint64(binary.BigEndian.Uint32(f.d[o+4:]))
	if n == 0 || all != 8+n*size || o+all > uint64(len(f.d)) {
		return nil
	}
	f.work += int(min(n*size, most))
	return f.d[o+8 : o+8+min(n*size, most)]
}

// service gives "https://host", with the port if it is not the usual one, if the record at o is a service.
func (f *burpProject) service(o uint64) string {
	if s, ok := f.svc[o]; ok {
		return s
	}
	s := ""
	if fs := f.record(o); len(fs) >= 3 && fs[1].n == 4 && fs[2].n == 1 {
		if name := f.record(f.ref(fs[0])); name != nil {
			if b := f.array(f.ref(name[0]), 2, 2*253); b != nil {
				u := make([]uint16, len(b)/2)
				for i := range u {
					u[i] = binary.BigEndian.Uint16(b[2*i:])
				}
				port := binary.BigEndian.Uint32(f.d[fs[1].at:])
				if host, kind := Normal(string(utf16.Decode(u))); port > 0 && port < 1<<16 && (kind == "host" || kind == "domain" || kind == "ip") {
					s = "http://" + host
					if f.d[fs[2].at] != 0 {
						s = "https://" + host
					}
					if port != 80 && s[4] == ':' || port != 443 && s[4] == 's' {
						s += ":" + strconv.Itoa(int(port))
					}
				}
			}
		}
	}
	if len(f.svc) < 1<<16 { // more distinct ones than that are no project of a person
		f.svc[o] = s
	}
	return s
}

// ImportBurpFile takes in the items of a project file of Burp Suite: b holds the bytes of it that are in use. What comes
// in of an item, and of which hosts: see burpIn. It says what came in.
func (m *Map) ImportBurpFile(b []byte, in func(string) bool) (string, error) {
	if n, ok := BurpUsed(b); !ok || n > int64(len(b)) {
		return "", errors.New("that file is no whole project file of Burp")
	}
	f := &burpProject{d: b, svc: map[uint64]string{}}
	in2 := m.burpIn(in)
	m.mu.Lock()
	for o := uint64(burpHead); o+7 < uint64(len(b)); o++ {
		if b[o] != 0 || b[o+1] != 0 || b[o+3] < 3 { // most places hold no record: tell it cheaply
			continue
		}
		fs := f.record(o)
		if fs == nil {
			continue
		}
		if f.work > 1<<20+4*len(b) { // Burp's own files stay far below: there, one array is named by a few records
			m.mu.Unlock()
			return "", errors.New("that file is no project file of Burp as osm knows them")
		}
		if len(fs) == 18 && fs[15].n == 4 && fs[6].n == 1 && fs[7].n == 1 { // an issue of the scanner, in version 00d4
			typ := binary.BigEndian.Uint32(b[fs[15].at:])
			path := f.array(f.ref(fs[2]), 1, 300)
			if svc := f.service(f.ref(fs[1])); svc != "" && burpIssue[typ][0] != "" && bytes.HasPrefix(path, []byte("/")) {
				sev, conf := [256]string{1: "Information", "Low", "Medium", "High"}, [256]string{1: "tentative", "firm", "certain"}
				in2.issue(svc+string(path), typ, sev[b[fs[6].at]], conf[b[fs[7].at]]) // another number: the usual severity of the kind
				continue
			}
		}
		svc, method, target, status, mime := "", "", "", "", ""
		for _, v := range fs {
			p := f.ref(v)
			if p == 0 {
				continue
			}
			if svc == "" {
				if svc = f.service(p); svc != "" {
					continue
				}
			}
			text := f.array(p, 1, 4096)
			line, rest, _ := bytes.Cut(text, []byte("\r\n"))
			if method == "" {
				if w := strings.Fields(string(line)); len(w) == 3 && methodRE.MatchString(w[0]) && strings.HasPrefix(w[2], "HTTP/") {
					method, target = w[0], w[1]
				}
			} else if status == "" && bytes.HasPrefix(line, []byte("HTTP/")) {
				if w := strings.Fields(string(line)); len(w) > 1 {
					status = w[1]
				}
				for _, h := range strings.Split(string(rest), "\r\n") {
					if k, v, _ := strings.Cut(h, ":"); strings.EqualFold(k, "content-type") {
						mime, _, _ = strings.Cut(v, ";")
					}
					if h == "" {
						break
					}
				}
			}
		}
		if svc == "" || method == "" {
			continue
		}
		if strings.HasPrefix(target, "/") {
			target = svc + target
		}
		in2.add(method, target, status, mime)
	}
	m.mu.Unlock()
	if in2.items == 0 {
		return "", fmt.Errorf("found no requests in that project file (its format is version %x): in Burp, select the items, right-click, \"Save selected items\", and import that file", b[12:14])
	}
	said, err := in2.save()
	if v := b[12:14]; v[0] != 0 || v[1] != 0xd4 {
		said += fmt.Sprintf("; the format of this file (version %x) is another than the one osm was checked with, so compare it with what Burp shows", v)
	}
	return said, err
}
