---
name: dotnet-web
description: "ASP.NET, IIS and SharePoint testing. Use when a target shows .aspx, .ashx or .asmx, __VIEWSTATE, Telerik, Microsoft-IIS, /_layouts/15/ or a leaked web.config with a machineKey: trace.axd, short names, ToolShell version check."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from Claude-BugHunter by Sachin Sharma (CC BY 4.0), see LICENSES"
---

# .NET web apps and SharePoint

Recognise it
- Old .NET Framework: X-AspNet-Version, ASP.NET_SessionId, .ASPXAUTH, __VIEWSTATE. ASP.NET Core: .AspNetCore.* cookies, no
  ViewState. SharePoint: header MicrosoftSharePointTeamServices, /_layouts/15/.

Steps
1. Leftovers: /trace.axd, /elmah.axd, /web.config.bak, /swagger, NAME.asmx?WSDL, NAME.svc?wsdl. 403 on trace.axd = only for
   the server itself, the default. If elmah or trace open: look at the list and your OWN request, never at others' sessions.
2. IIS short names: compare the status codes of
   curl -s -o /dev/null -w '%{http_code}\n' --path-as-is 'https://HOST/*~1*/.aspx'
   curl -s -o /dev/null -w '%{http_code}\n' --path-as-is 'https://HOST/zzzz*~1*/.aspx'
   also with -X OPTIONS. A steady difference = the first 6 letters of file names can be guessed (shortscan does it). Only a
   step: find the real file (a backup, an admin page) and report that.
3. ViewState: take __VIEWSTATE and __VIEWSTATEGENERATOR from the page.
   - Starts with /wE: readable and only signed. Otherwise encrypted too. Apps that target .NET 4.5 or later always encrypt.
   - Is its key a public one? badsecrets VIEWSTATE GENERATOR URL   works offline; give the URL, 4.5+ needs it.
   - A machineKey from a leaked web.config: test it against the page's own ViewState, offline as well.
   - A key that fits = code execution and forged .ASPXAUTH logins. The match is the proof. ysoserial.net: lab only.
   - "Validation of viewstate MAC failed" = the protection works.
4. Telerik: /Telerik.Web.UI.WebResource.axd?type=rau says "handler is registered" = it is there, no bug yet. Version: in the
   page's script addresses (Telerik.Web.UI, Version=...). CVE-2017-9248 (before R2 2017 SP1), CVE-2017-11317 (before R2 2017 SP2),
   CVE-2019-18935 (through 2019.3.1023, needs the keys). The public tools upload a DLL: lab only.
   CVE-2025-3600 (2011.2.712 to 2025.1.218) crashes the app: version only.
5. Access by path: /admin, /Admin/, /admin/x.aspx/y. In Core [AllowAnonymous] beats [Authorize], and a minimal API without
   RequireAuthorization() is open unless there is a FallbackPolicy.
6. With the code: BinaryFormatter, LosFormatter, TypeNameHandling other than None (insecure-deserialization); entities bound
   straight from the request (mass-assignment); Redirect(returnUrl) without Url.IsLocalUrl (open-redirect).

SharePoint
- All of 2016, 2019 and Subscription Edition say 16.0; the third number decides: 4xxx-5xxx = 2016, 10xxx = 2019, 14xxx and
  up = SE. The header can be older than the patches: say so.
- ToolShell, CVE-2025-53770, code without a login, used in the wild. Fixed in 16.0.5513.1001 (2016), 16.0.10417.20037 (2019),
  16.0.18526.20508 (SE). Report the version, don't send the exploit. ToolPane.aspx answering is no proof. It steals the
  machineKey, so after the patch the keys must be changed too. 2016 and 2019 get no more fixes since 14 July 2026.
- Without a login, then as a normal user:
  curl -s -H 'Accept: application/json' 'https://HOST/_api/web/lists?$select=Title,ItemCount'
  curl -s -H 'Accept: application/json' "https://HOST/_api/search/query?querytext='*'&rowlimit=1"

Proof
- The key that fits, one private list entry, or the real file behind a short name.

Do not report
- X-AspNet-Version, a readable ViewState, short names alone, ?WSDL alone, a stack trace without secrets.

## Also: ViewState fields, Blazor, Kestrel
- __VIEWSTATEENCRYPTED in the page = encrypted. Old targets (4.0 and below) take a signed one when that field is left out. 4.5 and newer need both keys, and ysoserial --path and --apppath.
- Blazor WASM (_framework/blazor.webassembly.js): all program files are public; take them, ilspycmd, look for keys, addresses and checks that only the page does. Blazor Server (/_blazor): rights must be checked
  in the handlers. CVE-2023-36558: 6.0.25, 7.0.14, 8.0.
- Kestrel, CVE-2025-55315: a bare \n in a chunk extension is read differently from the proxy: 8.0.21, 9.0.10, 2.3.6. By version.
- A WSDL you supply to a .NET Framework client: soap has it.
