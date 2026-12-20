package main

// Version, stamped at build time by build.sh (-ldflags -X); "dev" when built with a bare
// go build. Tag the repo (git tag vX.Y.Z) and rebuild to see the new version everywhere:
// osm -version, the chat banner, the one-shot header and the JSON result.
var (
	version = "dev" // git describe --tags --always --dirty, e.g. v0.2.0 or v0.2.0-3-gabc1234-dirty
	commit  = ""    // short HEAD, e.g. abc1234
)

func versionString() string {
	if version == "dev" && commit != "" {
		return "dev (" + commit + ")"
	}
	return version
}
