## What and why

<!-- One or two lines. Link the issue: Fixes #123 -->

## How it was tested

<!-- The commands you ran. For behavior or UI changes, add a live check too (a tmux capture or screenshot). -->

## Checklist

- [ ] In `agent/`: `gofmt -l .` prints nothing, and `go vet ./...` and `go test -race -count=1 ./...` pass
- [ ] New logic has a test; a bug fix has a test that fails without it
- [ ] No new dependencies (Go standard library only)
- [ ] Manual (`.github/MANUAL.md`) and `setup.sh` updated if commands, setup or safety behavior changed
- [ ] No keys, real targets, client data or live CTF flags in code, tests, docs or screenshots
- [ ] Changes to the sandbox, scope, proof check or secret masking are explained below

<!-- Safety notes, if any: -->
