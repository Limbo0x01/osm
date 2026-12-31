# Security policy

## Supported versions

osm is not at 1.0 yet. Only the latest release tag (`v0.x.y`) gets fixes. Update with `git pull && ./setup.sh`.

## Reporting a vulnerability

**Don't open a public issue.** Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/Limbo0x01/osm/security/advisories/new).

Please include:
- `osm -version`, your OS, and how bubblewrap is set up;
- the steps to reproduce, ideally against a local target;
- what an attacker gains.

We acknowledge reports within 7 days and keep you updated until the issue is fixed. Then we publish an advisory,
crediting you if you want.

## In scope

Breaking the guarantees in the manual's [Safety section](docs/safety.md#safety-what-the-agent-can-and-cant-touch):

- **Getting out of the sandbox.** For example writing outside the work folder, reading the hidden home folder,
  network access when it should be off, or seeing the host's environment, terminal or processes.
- **Leaking secrets.** API keys reaching the sandbox, the audit log, run folders, exports or saved lessons (which
  should be masked). Also `~/.osm/config.json` written with loose permissions.
- **A false proof.** The flag check accepting a flag that never appeared in a real command's output.
- **Running without approval.** Target-controlled content (pages, files, tool output) running a command without
  the approval your mode requires, or reaching a host outside the scope.
- **Using the browser panel without its address.** Another user of the computer, a web page or a target's content that
  reads or controls the page `/graph` opens.
- **Logic bugs** that run code or reach hosts the user didn't choose.

## Out of scope

- **Documented limits:** your own `!cmd` commands, and MCP servers or hooks you add, run outside the sandbox.
- **Model behavior:** wrong answers, refusals, or hallucinated findings that the proof check catches.
- **Bugs in third-party tools, models or servers.** Report those upstream.
- **Attacks that need a malicious `~/.osm/config.json` or write access to your machine.**

Research in good faith on your own install is welcome. Don't test other people's systems or osm users.
