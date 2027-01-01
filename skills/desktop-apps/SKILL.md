---
name: desktop-apps
description: "Desktop app testing: Electron, Tauri, .NET and Java clients. Use when the target is an installed program: app.asar, nodeIntegration, preload, ipcMain, tauri.conf.json, deep links like myapp://, thick client."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Desktop apps

First ask what a stranger can send into it: a link (myapp://), a message or file it shows, a page it opens, its updates, a local port.
What only the computer's owner can do to his own app is mostly no bug. Reading works here; running the app needs the user and a test computer.

Electron: resources/app.asar
- npx @electron/asar extract app.asar src     (needs npm; or playbook rea)
- grep -rnE 'nodeIntegration|contextIsolation|sandbox:|webSecurity|preload|openExternal|openPath|ipcMain\.(on|handle)|exposeInMainWorld|setAsDefaultProtocolClient|will-navigate|setWindowOpenHandler|loadURL' src
- A setting that isn't there has a safe default: nodeIntegration off since version 5, contextIsolation on since 12, sandbox on since 20.
- You need all three parts:
  1. Your script in a window: an xss in something it shows, or a link that takes the window to your page.
  2. A bridge: node in the page; a preload that passes any channel on, (c,...a) => ipcRenderer.invoke(c,...a) ; or a handler that takes a path, a
     command or an address. Does the handler check event.senderFrame?
  3. An effect outside the page: a file read or written, a program started.
  With part 1 alone it is an xss, not code execution.
- shell.openExternal with an address from content: anything but https: (file:, smb:, other programs' links) is the bug.
- Links: what does myapp://x?y=z do? A login token sent to a host in the link, a path, a text that becomes an option (--flag) of a program.

Tauri: the pages are inside the program file, so ask for the source if it is open
- Version 2: src-tauri/capabilities/*.json. Look for remote.urls (outside pages may call), wide file scopes like $HOME/**, shell rights.
  All commands in invoke_handler are open to every window unless build.rs limits them. Read each command that takes a path, address or arguments.
- Version 1: "allowlist" in tauri.conf.json.

.NET, Java, native
- Does it talk to the database directly? Then the database's password is in the program or its settings, and every user has everything. Look for
  this first: connection strings in *.config, *.json, *.ini, the registry. Show that it is there; log in only with the user's leave.
- Otherwise the server is a normal API: hidden buttons and roles that only the program checks (admin-functions, idor). Code: playbook rea.
- The traffic needs a proxy on the test computer, set up by the user.

All of them
- A local port or websocket: can any web page reach it (dns-rebinding, cors-misconfiguration, web-sockets)?
- Updates over http, or installed without a signature check. Read the updater's code, don't attack the server.
- A program folder or service file that normal users may write, and an administrator's service runs it.

Proof
- A link or message from your second account makes the app on YOUR test computer write a marker file or open the calculator. Give the version and system.

Do not report
- The code can be unpacked, no obfuscation, developer tools open, no certificate pinning, anything that needs administrator rights first, the
  user's own token in his own files.

Fix
- Keep the defaults, small named bridge functions, check everything in the main process, only https in openExternal, lock navigation, signed updates.

## Also: writable program folder, shared objects, switches in links
- Electron: v8_context_snapshot.bin and resources are loaded as code without a signature check. May an ordinary user write them (installs under AppData\Local\Programs)?
- contextIsolation off is enough, even without nodeIntegration: page script can replace built-ins (Function.prototype.call, Array.prototype.join) that the preload uses.
- A link of the app's scheme that reaches the command line: does --gpu-launcher=calc or --inspect get in?
