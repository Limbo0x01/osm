# Playbooks

The playbooks osm ships with. `setup.sh` copies each folder to `~/.osm/skills/` and updates the files that
nobody edited since; yours and the ones you changed stay as they are. The agent sees their names. When a bug or challenge fits one, it
loads that playbook: the first 4000 characters, plus where to read the rest and any extra files in its folder.

## Categories

<p>
  <a href="#injection"><img src="https://img.shields.io/badge/Injection-16-f85149?style=for-the-badge" alt="Injection (16)"></a>
  <a href="#browser"><img src="https://img.shields.io/badge/Browser-16-db6d28?style=for-the-badge" alt="Browser (16)"></a>
  <a href="#login-and-access"><img src="https://img.shields.io/badge/Login%20and%20access-16-d29922?style=for-the-badge" alt="Login and access (16)"></a>
  <a href="#server-side"><img src="https://img.shields.io/badge/Server%20side-16-a371f7?style=for-the-badge" alt="Server side (16)"></a>
  <a href="#http-and-proxies"><img src="https://img.shields.io/badge/HTTP%20and%20proxies-9-1f6feb?style=for-the-badge" alt="HTTP and proxies (9)"></a>
  <a href="#apis-and-frameworks"><img src="https://img.shields.io/badge/APIs%20and%20frameworks-18-388bfd?style=for-the-badge" alt="APIs and frameworks (18)"></a>
  <a href="#cloud-and-containers"><img src="https://img.shields.io/badge/Cloud%20and%20containers-9-39c5cf?style=for-the-badge" alt="Cloud and containers (9)"></a>
  <a href="#apps-and-devices"><img src="https://img.shields.io/badge/Apps%20and%20devices-9-3ddc84?style=for-the-badge" alt="Apps and devices (9)"></a>
  <a href="#secrets-and-supply-chain"><img src="https://img.shields.io/badge/Secrets%20and%20supply%20chain-6-bf8700?style=for-the-badge" alt="Secrets and supply chain (6)"></a>
  <a href="#ai-apps"><img src="https://img.shields.io/badge/AI%20apps-6-db61a2?style=for-the-badge" alt="AI apps (6)"></a>
  <a href="#recon"><img src="https://img.shields.io/badge/Recon-10-2da44e?style=for-the-badge" alt="Recon (10)"></a>
  <a href="#exploits-and-red-team"><img src="https://img.shields.io/badge/Exploits%20and%20red%20team-8-cf222e?style=for-the-badge" alt="Exploits and red team (8)"></a>
  <a href="#internal-network"><img src="https://img.shields.io/badge/Internal%20network-21-8b4513?style=for-the-badge" alt="Internal network (21)"></a>
  <a href="#blue-team"><img src="https://img.shields.io/badge/Blue%20team-20-0969da?style=for-the-badge" alt="Blue team (20)"></a>
  <a href="#method"><img src="https://img.shields.io/badge/Method-10-6e7781?style=for-the-badge" alt="Method (10)"></a>
  <a href="#web3"><img src="https://img.shields.io/badge/Web3-2-0e8a7d?style=for-the-badge" alt="Web3 (2)"></a>
  <a href="#ctf"><img src="https://img.shields.io/badge/CTF-11-8250df?style=for-the-badge" alt="CTF (11)"></a>
</p>

| Category | Playbooks | What it covers |
|---|---:|---|
| [**Injection**](#injection) | 16 | SQL, NoSQL, commands, templates, XML and other text that becomes code |
| [**Browser**](#browser) | 16 | XSS, CSRF, CORS and what else happens in a victim's browser |
| [**Login and access**](#login-and-access) | 16 | Accounts, sessions, tokens, and data of other users |
| [**Server side**](#server-side) | 16 | SSRF, files, code execution, race conditions, business logic |
| [**HTTP and proxies**](#http-and-proxies) | 9 | Smuggling, caches, hosts, firewalls and hidden parameters |
| [**APIs and frameworks**](#apis-and-frameworks) | 18 | GraphQL, gRPC, SOAP, webhooks, WordPress, and the frameworks and products behind a site |
| [**Cloud and containers**](#cloud-and-containers) | 9 | AWS, Azure, Google Cloud, Supabase, Firebase, Kubernetes, container escape |
| [**Apps and devices**](#apps-and-devices) | 9 | Android, iOS, desktop and Mac apps, firmware, industrial systems |
| [**Secrets and supply chain**](#secrets-and-supply-chain) | 6 | Leaked keys, pipelines, packages, open .git folders, infrastructure code |
| [**AI apps**](#ai-apps) | 6 | Prompt injection, document bots, MCP servers, agents that act, and models as targets |
| [**Recon**](#recon) | 10 | Domains, hosts, owners, code, scripts and public sources |
| [**Exploits and red team**](#exploits-and-red-team) | 8 | Exploit development, known CVEs, fuzzing, binaries, first access |
| [**Internal network**](#internal-network) | 21 | Active Directory, Entra ID, open services, hashes, Wi-Fi, from a shell to root |
| [**Blue team**](#blue-team) | 20 | Logs, incidents, captures, malware and mails; detection rules, hardening, what to fix first |
| [**Method**](#method) | 10 | How to plan a hunt, read source code and patches, chain small bugs, check and report them |
| [**Web3**](#web3) | 2 | Smart contracts, and what a token's owner can do |
| [**CTF**](#ctf) | 11 | Every CTF category, from the first look to the writeup |

### Injection

[`command-injection`](command-injection/SKILL.md) · [`crlf-injection`](crlf-injection/SKILL.md) · [`css-injection`](css-injection/SKILL.md) · [`csv-injection`](csv-injection/SKILL.md) · [`latex-injection`](latex-injection/SKILL.md) · [`ldap-injection`](ldap-injection/SKILL.md) · [`nosql-injection`](nosql-injection/SKILL.md) · [`orm-leak`](orm-leak/SKILL.md) · [`server-side-include-injection`](server-side-include-injection/SKILL.md) · [`sql-injection`](sql-injection/SKILL.md) · [`ssti`](ssti/SKILL.md) · [`xpath-injection`](xpath-injection/SKILL.md) · [`xslt-injection`](xslt-injection/SKILL.md) · [`xxe`](xxe/SKILL.md) · [`graph-databases`](graph-databases/SKILL.md) · [`second-order`](second-order/SKILL.md)

### Browser

[`clickjacking`](clickjacking/SKILL.md) · [`client-side-path-traversal`](client-side-path-traversal/SKILL.md) · [`cors-misconfiguration`](cors-misconfiguration/SKILL.md) · [`cross-site-request-forgery`](cross-site-request-forgery/SKILL.md) · [`dns-rebinding`](dns-rebinding/SKILL.md) · [`dom-clobbering`](dom-clobbering/SKILL.md) · [`open-redirect`](open-redirect/SKILL.md) · [`prototype-pollution`](prototype-pollution/SKILL.md) · [`tabnabbing`](tabnabbing/SKILL.md) · [`web-sockets`](web-sockets/SKILL.md) · [`xs-leak`](xs-leak/SKILL.md) · [`xss`](xss/SKILL.md) · [`csp-bypass`](csp-bypass/SKILL.md) · [`postmessage`](postmessage/SKILL.md) · [`browser-extension`](browser-extension/SKILL.md) · [`xssi`](xssi/SKILL.md)

### Login and access

[`account-takeover`](account-takeover/SKILL.md) · [`admin-functions`](admin-functions/SKILL.md) · [`brute-force-rate-limit`](brute-force-rate-limit/SKILL.md) · [`idor`](idor/SKILL.md) · [`insecure-randomness`](insecure-randomness/SKILL.md) · [`jwt`](jwt/SKILL.md) · [`mass-assignment`](mass-assignment/SKILL.md) · [`mfa-bypass`](mfa-bypass/SKILL.md) · [`oauth`](oauth/SKILL.md) · [`password-reset`](password-reset/SKILL.md) · [`saml-injection`](saml-injection/SKILL.md) · [`session-management`](session-management/SKILL.md) · [`personal-data`](personal-data/SKILL.md) · [`sso-provisioning`](sso-provisioning/SKILL.md) · [`passkeys`](passkeys/SKILL.md) · [`keycloak`](keycloak/SKILL.md)

### Server side

[`business-logic-errors`](business-logic-errors/SKILL.md) · [`denial-of-service`](denial-of-service/SKILL.md) · [`directory-traversal`](directory-traversal/SKILL.md) · [`external-variable-modification`](external-variable-modification/SKILL.md) · [`file-inclusion`](file-inclusion/SKILL.md) · [`file-upload`](file-upload/SKILL.md) · [`headless-browser`](headless-browser/SKILL.md) · [`insecure-deserialization`](insecure-deserialization/SKILL.md) · [`insecure-management-interface`](insecure-management-interface/SKILL.md) · [`java-rmi`](java-rmi/SKILL.md) · [`race-condition`](race-condition/SKILL.md) · [`rce`](rce/SKILL.md) · [`regular-expression`](regular-expression/SKILL.md) · [`ssrf`](ssrf/SKILL.md) · [`type-juggling`](type-juggling/SKILL.md) · [`zip-slip`](zip-slip/SKILL.md)

### HTTP and proxies

[`encoding-transformations`](encoding-transformations/SKILL.md) · [`hidden-parameters`](hidden-parameters/SKILL.md) · [`host-header`](host-header/SKILL.md) · [`parameter-pollution`](parameter-pollution/SKILL.md) · [`request-smuggling`](request-smuggling/SKILL.md) · [`reverse-proxy-misconfigurations`](reverse-proxy-misconfigurations/SKILL.md) · [`virtual-hosts`](virtual-hosts/SKILL.md) · [`waf-bypass`](waf-bypass/SKILL.md) · [`web-cache-deception`](web-cache-deception/SKILL.md)

### APIs and frameworks

[`google-web-toolkit`](google-web-toolkit/SKILL.md) · [`graphql`](graphql/SKILL.md) · [`nextjs`](nextjs/SKILL.md) · [`spring-boot`](spring-boot/SKILL.md) · [`signed-requests`](signed-requests/SKILL.md) · [`grpc`](grpc/SKILL.md) · [`soap`](soap/SKILL.md) · [`webhooks`](webhooks/SKILL.md) · [`dotnet-web`](dotnet-web/SKILL.md) · [`node-web`](node-web/SKILL.md) · [`php-frameworks`](php-frameworks/SKILL.md) · [`python-web`](python-web/SKILL.md) · [`wordpress`](wordpress/SKILL.md) · [`enterprise-apps`](enterprise-apps/SKILL.md) · [`saas-platforms`](saas-platforms/SKILL.md) · [`rails-web`](rails-web/SKILL.md) · [`cms`](cms/SKILL.md) · [`odata`](odata/SKILL.md)

### Cloud and containers

[`cloud-misconfiguration`](cloud-misconfiguration/SKILL.md) · [`kubernetes`](kubernetes/SKILL.md) · [`subdomain-takeover`](subdomain-takeover/SKILL.md) · [`backend-service`](backend-service/SKILL.md) · [`presigned-urls`](presigned-urls/SKILL.md) · [`container-escape`](container-escape/SKILL.md) · [`vault`](vault/SKILL.md) · [`gitops`](gitops/SKILL.md) · [`openshift-rancher`](openshift-rancher/SKILL.md)

### Apps and devices

[`android`](android/SKILL.md) · [`ios`](ios/SKILL.md) · [`desktop-apps`](desktop-apps/SKILL.md) · [`macos`](macos/SKILL.md) · [`firmware`](firmware/SKILL.md) · [`industrial`](industrial/SKILL.md) · [`bluetooth`](bluetooth/SKILL.md) · [`voip`](voip/SKILL.md) · [`office-devices`](office-devices/SKILL.md)

### Secrets and supply chain

[`api-key-leaks`](api-key-leaks/SKILL.md) · [`ci-cd`](ci-cd/SKILL.md) · [`dependency-confusion`](dependency-confusion/SKILL.md) · [`insecure-source-code-management`](insecure-source-code-management/SKILL.md) · [`infrastructure-code`](infrastructure-code/SKILL.md) · [`dependency-audit`](dependency-audit/SKILL.md)

### AI apps

[`ai-pentest`](ai-pentest/SKILL.md) · [`mcp-servers`](mcp-servers/SKILL.md) · [`prompt-injection`](prompt-injection/SKILL.md) · [`ai-agents`](ai-agents/SKILL.md) · [`rag`](rag/SKILL.md) · [`model-files`](model-files/SKILL.md)

### Recon

[`osint-methodology`](osint-methodology/SKILL.md) · [`osint-tools`](osint-tools/SKILL.md) · [`recon-code`](recon-code/SKILL.md) · [`recon-investigate`](recon-investigate/SKILL.md) · [`recon-names`](recon-names/SKILL.md) · [`recon-network`](recon-network/SKILL.md) · [`recon-ownership`](recon-ownership/SKILL.md) · [`recon-triage`](recon-triage/SKILL.md) · [`javascript-files`](javascript-files/SKILL.md) · [`mail-spoofing`](mail-spoofing/SKILL.md)

### Exploits and red team

[`cve-exploits`](cve-exploits/SKILL.md) · [`edr-evasion`](edr-evasion/SKILL.md) · [`exploit-development`](exploit-development/SKILL.md) · [`fuzzing`](fuzzing/SKILL.md) · [`initial-access`](initial-access/SKILL.md) · [`kernel-mitigations`](kernel-mitigations/SKILL.md) · [`rea`](rea/SKILL.md) · [`shellcode`](shellcode/SKILL.md)

`rea` needs the REA MCP server: `/mcp add rea`.

### Internal network

[`active-directory`](active-directory/SKILL.md) · [`ad-certificates`](ad-certificates/SKILL.md) · [`entra-id`](entra-id/SKILL.md) · [`lateral-movement`](lateral-movement/SKILL.md) · [`linux-privesc`](linux-privesc/SKILL.md) · [`network-services`](network-services/SKILL.md) · [`open-databases`](open-databases/SKILL.md) · [`password-cracking`](password-cracking/SKILL.md) · [`tls`](tls/SKILL.md) · [`wifi`](wifi/SKILL.md) · [`windows-privesc`](windows-privesc/SKILL.md) · [`sap`](sap/SKILL.md) · [`vmware`](vmware/SKILL.md) · [`vpn-appliances`](vpn-appliances/SKILL.md) · [`okta`](okta/SKILL.md) · [`sql-server`](sql-server/SKILL.md) · [`sccm`](sccm/SKILL.md) · [`backup-servers`](backup-servers/SKILL.md) · [`monitoring-platforms`](monitoring-platforms/SKILL.md) · [`network-devices`](network-devices/SKILL.md) · [`device-management`](device-management/SKILL.md)

### Blue team

[`alert-triage`](alert-triage/SKILL.md) · [`cloud-hardening`](cloud-hardening/SKILL.md) · [`fix-check`](fix-check/SKILL.md) · [`fix-priority`](fix-priority/SKILL.md) · [`identity-review`](identity-review/SKILL.md) · [`server-hardening`](server-hardening/SKILL.md) · [`threat-model`](threat-model/SKILL.md) · [`cloud-logs`](cloud-logs/SKILL.md) · [`detection-rules`](detection-rules/SKILL.md) · [`incident-response`](incident-response/SKILL.md) · [`log-hunting`](log-hunting/SKILL.md) · [`malware-triage`](malware-triage/SKILL.md) · [`packet-capture`](packet-capture/SKILL.md) · [`phishing-mail`](phishing-mail/SKILL.md) · [`windows-logs`](windows-logs/SKILL.md) · [`compliance-mapping`](compliance-mapping/SKILL.md) · [`threat-intel`](threat-intel/SKILL.md) · [`windows-artifacts`](windows-artifacts/SKILL.md) · [`windows-hardening`](windows-hardening/SKILL.md) · [`macos-incident`](macos-incident/SKILL.md)

### Method

[`bug-identification`](bug-identification/SKILL.md) · [`exploit-chaining`](exploit-chaining/SKILL.md) · [`fast-checking`](fast-checking/SKILL.md) · [`hunt-plan`](hunt-plan/SKILL.md) · [`finding-check`](finding-check/SKILL.md) · [`report-writing`](report-writing/SKILL.md) · [`patch-diff`](patch-diff/SKILL.md) · [`source-review`](source-review/SKILL.md) · [`native-code-review`](native-code-review/SKILL.md) · [`crypto-review`](crypto-review/SKILL.md)

### Web3

[`smart-contracts`](smart-contracts/SKILL.md) · [`token-contracts`](token-contracts/SKILL.md)

### CTF

[`ctf-ai-ml`](ctf-ai-ml/SKILL.md) · [`ctf-crypto`](ctf-crypto/SKILL.md) · [`ctf-forensics`](ctf-forensics/SKILL.md) · [`ctf-malware`](ctf-malware/SKILL.md) · [`ctf-misc`](ctf-misc/SKILL.md) · [`ctf-osint`](ctf-osint/SKILL.md) · [`ctf-pwn`](ctf-pwn/SKILL.md) · [`ctf-reverse`](ctf-reverse/SKILL.md) · [`ctf-web`](ctf-web/SKILL.md) · [`ctf-writeup`](ctf-writeup/SKILL.md) · [`solve-challenge`](solve-challenge/SKILL.md)

## Write your own

A playbook is a folder with a `SKILL.md`. Give it a `description:` front matter line (or make the first line
say what it's for), then the steps. Put it in `~/.osm/skills/<name>/`, and `/skills` lists it.
`idor/SKILL.md` is a short one to copy.

Lessons are different: osm writes them itself after a proven win (see `../lessons/`).

## Sources and licenses

- `ctf-*`, `solve-challenge`: from [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills), MIT,
  © 2026. See `LICENSES/ctf-skills.txt`.
- These contain text of [claude-red](https://github.com/SnailSploit/Claude-Red), MIT, see `LICENSES/claude-red.txt`:
  ai-pentest, bug-identification, edr-evasion, exploit-development, fast-checking, file-upload, fuzzing, graphql,
  initial-access, insecure-deserialization, jwt, kernel-mitigations, oauth, open-redirect, osint-methodology, osint-tools,
  parameter-pollution, race-condition, rce, request-smuggling, shellcode, sql-injection, ssrf, ssti, waf-bypass, xss, xxe.
  `android`, `cloud-misconfiguration` and `kubernetes` were written for osm with ideas from it.
- The other web, method, AI, recon and exploit playbooks, and parts of those, were written from
  [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT, © 2019, see
  `LICENSES/PayloadsAllTheThings.txt`) and the public references each one links. A few payloads in `ssti` credit
  HackTricks.
- `mcp-servers`, `admin-functions`: written for osm with ideas from
  [Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills), Apache-2.0, see
  `LICENSES/Anthropic-Cybersecurity-Skills.txt`.
- `patch-diff`, `infrastructure-code`, `grpc`, `sso-provisioning`: written for osm with ideas from
  [security-agent-skills](https://github.com/UnboundCompute/security-agent-skills), MIT, see `LICENSES/security-agent-skills.txt`.
- `wordpress`, `vpn-appliances`, `vmware`: the same with [recon-skills](https://github.com/uphiago/recon-skills), MIT, see `LICENSES/recon-skills.txt`.
- `bluetooth`: the same with claude-red, MIT, see `LICENSES/claude-red.txt`.
- `log-hunting`, `windows-logs`, `cloud-logs`: the same with secskills, MIT, see `LICENSES/secskills.txt`.
- `malware-triage`: the same with malware-analysis-claude-skills, MIT, see `LICENSES/malware-analysis-claude-skills.txt`.
- `fix-check`: the same with pentest-ai-agents, MIT, see `LICENSES/pentest-ai-agents.txt`.
- `rag`, `dotnet-web`, `okta`: the same with [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), CC BY 4.0, see
  `LICENSES/Claude-BugHunter.txt`.
- The sections "Also: ..." at the end of many playbooks, and `sccm`, `backup-servers`, `cms`, `monitoring-platforms`, `passkeys`, `vault`, `gitops`, `keycloak`,
  `openshift-rancher`, `network-devices`, `model-files`, `office-devices`, `native-code-review`, `crypto-review`, `windows-artifacts`, `windows-hardening`,
  `macos-incident`, `device-management`, `dependency-audit`, `mail-spoofing`, `odata`, `xssi`: written for osm after reading about forty public collections of
  skills. They hold facts in our words, no text of others. Most ideas came by way of [redcat](https://github.com/aels/redcat) (a collection of many authors),
  [xalgorix](https://github.com/xalgorix/xalgorix), [sectinel](https://github.com/Mikaru0Mystic/sectinel) and
  [Decepticon](https://github.com/BitterSecurity/Decepticon) (Apache-2.0), and the sources named above. CVE numbers and versions were compared with the CVE records.
- All others in Internal network, Blue team, Apps and devices, and the newer ones elsewhere: written for osm. Each file's `credit` line says so.
- `ai-agents`, `finding-check`, `hunt-plan`, `ios`, `javascript-files`, `personal-data`, `report-writing`, `signed-requests`,
  `smart-contracts`, `token-contracts`: written for osm. The choice of topics comes from
  [Agentic-Bug-Hunter](https://github.com/awarexone/Agentic-Bug-Hunter) (MIT); no text of it is in them.
- `recon-*`: written for osm after Jason Haddix's talk [Recon like an adversary](https://www.youtube.com/watch?v=SVfFpVig-nw).
  Each says which part is his and which is ours.
- `idor`, `exploit-chaining`: written for osm.
