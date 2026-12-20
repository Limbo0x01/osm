package main

import "testing"

func TestVersionString(t *testing.T) {
	oldV, oldC := version, commit
	defer func() { version, commit = oldV, oldC }()
	for _, tc := range []struct{ v, c, want string }{
		{"v0.2.0", "8641a7d", "v0.2.0"},                       // tagged build: the tag
		{"v0.2.0-3-gabc1234", "abc1234", "v0.2.0-3-gabc1234"}, // past a tag
		{"v0.2.0-dirty", "abc1234", "v0.2.0-dirty"},
		{"dev", "abc1234", "dev (abc1234)"}, // no tag yet
		{"dev", "", "dev"},                  // bare go build
	} {
		version, commit = tc.v, tc.c
		if got := versionString(); got != tc.want {
			t.Errorf("version=%q commit=%q: %q, want %q", tc.v, tc.c, got, tc.want)
		}
	}
}
