---
name: android
description: "Android app (APK) testing. Use when a target has an Android app: read the APK for hosts, keys, exported components, deep links and WebViews, then test the API behind it."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from claude-red (MIT), see LICENSES"
---

# Android

Most of the money is in the API behind the app, so read the app for addresses first. Hosts that come out of it still have
to be in scope.

Open it
   apktool d app.apk -o app; jadx -d src app.apk      (.xapk or .apks: unzip it first, the base APK has the code)
   React Native: assets/index.android.bundle; file says Hermes bytecode? hbc-decompiler FILE out.js (hermes-dec), or strings. Flutter: strings lib/*/libapp.so. Cordova: assets/www/.

Read
1. Addresses and keys: grep -rhoE 'https?://[^" <>]+' src app/res | sort -u; app/res/values/strings.xml; then
   grep -rnE 'AKIA|AIza|sk_live_|secret|firebaseio|amazonaws' src app/res. Old versions of the API (/v1/) and staging hosts
   are the best finds. Requests signed in the app: the key is in there, so sign your own.
   Ask the user for older versions of the app too: keys taken out of a new one often still work.
2. app/AndroidManifest.xml: what can another app or a web page reach?
   - exported="true" on an activity, service, receiver or provider, without a permission, or with one that is only protectionLevel normal. An intent-filter also exports it
     when targetSdkVersion (app/apktool.yml) is below 31.
   - <data android:scheme=...> with BROWSABLE: a deep link, which any web page can open.
   - debuggable="true".
3. For each one, its code (onCreate, onNewIntent, getIntent, getData): where does the stranger's text go?
   - into webView.loadUrl: is the host checked with equals, or with contains, startsWith or endsWith
     (https://acme.com.evil.test, https://acme.com@evil.test)? Does the WebView send the user's token in a header?
   - into startActivity(getIntent().getParcelableExtra(...)): intent redirection, it reaches components that are not exported
   - into a provider's openFile or query: ../ in the path (directory-traversal), SQL in the selection (sql-injection)
   - into an action without a question: pay, log in, change the address, link an account
4. WebView: addJavascriptInterface: what do the methods with @JavascriptInterface give a page (token, files)? Only these can be
   called when targetSdkVersion is 17 or more. setAllowUniversalAccessFromFileURLs(true) with a file of the attacker's.
5. OAuth through a custom scheme (acme://callback): another app can take the same scheme. PKCE (oauth)?
6. Firebase, buckets, Cognito: cloud-misconfiguration.

Try it (an emulator or a phone of the user's, with a test account; no device here: say so, and give the commands)
   adb shell am start -W -a android.intent.action.VIEW -d 'acme://open?url=https://example.com'
   adb shell am start -n com.acme.app/.SecretActivity --es id 2
   adb shell content query --uri content://com.acme.app.provider/users
   adb cannot stand for another app everywhere: shell has more rights. Confirm with a small app, or a link in a page.
   Traffic: an app for Android 7 or later does not trust the user's CA: a rooted emulator with a system CA, or frida.

Proof
- The link or the intent, and what came of it: the token at your own server, the other user's data. Read in the code
  but not run: call it "likely".

Do not report
- No certificate pinning, root detection or obfuscation. What needs root or the unlocked phone.
- An exported launcher activity, a Firebase or Maps key alone (but see AIza in api-key-leaks), allowBackup, a token in the app's own private folder.

## Also: traffic that doesn't come, Android 14 certificates, .NET apps, PendingIntent, attestation
- Nothing in the proxy though the app works is not always pinning. unknown_ca: the certificate isn't trusted. Nothing at all: the app ignores the proxy (Flutter, gRPC): send port 443 over
  with iptables DNAT or a VPN app, proxy in invisible mode. Handshake, then refused: client certificate, look for a .p12 in the app. Flutter has its own TLS: reflutter app.apk, sign
  it again; Java hooks do nothing. blutter on lib/arm64-v8a gives its names and strings.
- Android 14 and newer read CAs from /apex/com.android.conscrypt/cacerts; one in /system/etc/security/cacerts is ignored. Mount over it in zygote's name space (Magisk modules do it).
- Change an app on your own phone: apktool d; add a network_security_config that trusts user certificates; apktool b; zipalign -P 16 -f 4; apksigner sign; uninstall the old one first.
- .NET (Xamarin, MAUI): the code is in assemblies/*.dll or assemblies.blob (pyxamstore unpack), then ilspycmd.
- A permission on an exported component protects only if its <permission> has protectionLevel signature. "normal", or none named: every app gets it.
- Link filters decide only who opens a normal link. Another app can name the activity and send any address: adb shell am start -n PKG/.Activity -d https://YOURS/
- PendingIntent with FLAG_MUTABLE (or no flag below target 31) around an empty or implicit Intent: the receiver fills it in and acts as the app.
- A provider that isn't exported but has grantUriPermissions="true" is reached through intent redirection. res/xml: root-path or path="." gives all files.
- Names from getLastPathSegment() are decoded: ..%2F..%2Fx leaves the folder. addJavascriptInterface is seen by every frame, iframes too.
- BiometricPrompt without a CryptoObject is only a yes that a hook can say. DexClassLoader from storage others write.
- Play Integrity and App Attest: test the server. The same token twice, one of another app, another body under it, an old one: all must fail.
