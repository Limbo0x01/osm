---
name: ios
description: "iOS app (IPA) testing. Use when a target has an iPhone or iPad app: read the bundle for hosts, URL schemes, universal links and keys, then test its API."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# iOS

As on Android, the API behind the app is where most bugs are. Apps from the App Store are encrypted: you need an IPA that the user
got from the program, or decrypted on a jailbroken phone of theirs. Without one, test the API and the links.

Open it
   unzip app.ipa -d app; cd app/Payload/*.app; plutil -p Info.plist (Linux: plistutil -i Info.plist, or python3 plistlib)
   strings -n 8 BINARY | grep -E 'https?://|key|secret'; frameworks are in Frameworks/. React Native: main.jsbundle (Hermes bytecode? as in android). Flutter: App.framework.

Read
1. Hosts and keys, also in every .plist, .json and GoogleService-Info.plist (Firebase: cloud-misconfiguration).
2. CFBundleURLTypes: the app's own schemes. Any app or web page can open them, and another app can take the same one: a login code that comes
   back through acme:// can be caught (oauth, PKCE).
3. Universal links: https://HOST/.well-known/apple-app-site-association lists the paths that open in the app. An open redirect or a wide
   path there leads into the app's WebView.
4. What a link may do: does it load a given address in a WebView with the user's session, or act without asking?
5. WKWebView: the script message handlers, and which pages may call them.
6. NSAppTransportSecurity exceptions: which hosts may be spoken to without TLS?

On the user's own phone (none here: give the commands)
- Traffic through a proxy with its certificate trusted in the settings; with pinning, a jailbroken phone and frida or objection.
- xcrun simctl openurl booted 'acme://...' works only with a build for the simulator, not with an App Store app.
- Login with Face ID: if the app only asks yes or no and the token lies in the keychain without that lock, it is decoration.

Proof: the link and what came of it, or the API's answer. Read but not run is "likely".

Do not report
- No pinning or jailbreak check, what needs a jailbroken or unlocked phone, a Firebase key alone (but see AIza in api-key-leaks), plain data in the app's own folder.

## Also: encrypted binary, keychain, entitlements
- otool -l BIN | grep -A4 ENCRYPTION_INFO: cryptid 1 = still encrypted, strings show nothing. On the user's jailbroken phone: bagbak or frida-ios-dump, extensions in PlugIns/ too.
- Keychain (objection: ios keychain dump): kSecAttrAccessibleAlways = readable while locked: finding. AfterFirstUnlock is weak for long-lived tokens. Without ThisDeviceOnly it goes
  into backups. Entries outlive the app.
- codesign -d --entitlements :- App.app : get-task-allow true in a shop release is a finding.
