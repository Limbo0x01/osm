package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What osm started must not go on sending when osm itself is killed.
func TestNothingOutlivesOsm(t *testing.T) {
	const mark = "86399.25" // sleep's argument, to find it by
	if os.Getenv("OSM_TEST_ORPHAN") != "" {
		tl := newTools(t, true)
		tl.Box.command(context.Background(), "sleep", mark).Start()
		time.Sleep(time.Minute)
		return
	}
	needNet(t)
	alive := func() bool {
		all, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, f := range all {
			if b, _ := os.ReadFile(f); string(b) == "sleep\x00"+mark+"\x00" {
				return true
			}
		}
		return false
	}
	wait := func(want bool) bool {
		for i := 0; i < 100 && alive() != want; i++ {
			time.Sleep(100 * time.Millisecond)
		}
		return alive() == want
	}
	osm := exec.Command(os.Args[0], "-test.run", "^"+t.Name()+"$")
	osm.Env = append(os.Environ(), "OSM_TEST_ORPHAN=1")
	var out strings.Builder
	osm.Stdout, osm.Stderr = &out, &out
	if err := osm.Start(); err != nil {
		t.Fatal(err)
	}
	if !wait(true) {
		osm.Process.Kill()
		t.Fatal("the program never started: ", out.String())
	}
	osm.Process.Kill()
	osm.Wait()
	if !wait(false) {
		exec.Command("pkill", "-9", "-f", "sleep "+mark).Run()
		t.Fatal("it goes on without osm")
	}
}
