---
name: sap
description: "SAP testing: NetWeaver, Fiori, SAP GUI, gateway, message server. Use when a scope has /sap/public/info, /irj/portal, sap-client, or ports such as 3200, 3300, 3600, 50000 and 50013."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# SAP

These systems hold wages, suppliers and payments. Work on the test system (the user names it), read only. NN = instance number, 00 to 99.

Ports: 32NN SAP GUI, 33NN gateway, 36NN message server, 80NN and 443NN web (ABAP), 5NN00 web (Java), 5NN13 control service, 81NN message
server web, 3299 SAProuter.

Without a login
1. curl -sk https://H/sap/public/info       system name, kernel, database, inner address. Low by itself.
2. ABAP web: /sap/bc/gui/sap/its/webgui, /sap/bc/ui5_ui5/ui2/ushell/shells/abap/FioriLaunchpad.html, /sap/bc/soap/rfc (a login here means
   functions can be called over the web), /sap/opu/odata/. Java: /irj/portal, /nwa, /wsnavigator.
3. Control service: curl -s http://H:5NN13/?wsdl . Then GetVersionInfo or GetProcessList:
   curl -s http://H:5NN13/ -H 'Content-Type: text/xml' -d '<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><e:Body><GetVersionInfo xmlns="urn:SAPControl"/></e:Body></e:Envelope>'
   Reading without a login is a finding if logs or parameters come too. Call nothing named Start, Stop, OSExecute.
4. Message server: http://H:81NN/msgserver/text/logon lists the servers. 36NN and 39NN belong inside only.
5. Gateway 33NN: may strangers start programs? That depends on the lists secinfo and reginfo (gw/acl_mode = 1). Ask for the parameters;
   don't try it, it runs code.

Known bugs, by presence and patch level
- CVE-2025-31324: /developmentserver/metadatauploader answers without a login (Visual Composer, an add-on). Send no file.
  Attacked widely: if it was open, tell the user to look for unknown .jsp files and go on with incident-response.
- CVE-2020-6287: /CTCWebService/CTCWebServiceBean?wsdl answers without a login (Java, 7.30 to 7.50). Call none of its functions: they create users.
- CVE-2022-22536: request smuggling in the web dispatcher and ICM. By kernel version, it mixes up other people's requests.
  Each has a SAP note: ask whether it is installed. A page that answers isn't proof that the note is missing.

Default accounts, only with the user's OK: one try each, five wrong ones lock. Per client (000, 001, 066 and the working ones)
  SAP* 06071992 or PASS      DDIC 19920706      EARLYWATCH SUPPORT (066)      TMSADM PASSWORD (000)      SAPCPIC ADMIN

With a login
- Which transactions open that shouldn't? SE38, SA38 (programs), SE16, SE16N (any table), SU01 (users), SM49, SM69 (system commands), SE37, STMS.
- Profile SAP_ALL or SAP_NEW on a person; S_TABU_DIS with *; S_RFC with *; S_DEVELOP with change rights in production.
- Table USR02 (password hashes) readable: show the column names, no hashes. RFC connections in SM59 with a stored user lead on to other systems.
- Own programs: AUTHORITY-CHECK missing before reading, EXEC SQL or a WHERE built from text, CALL 'SYSTEM', OPEN DATASET with a name from the user.
- Fiori and OData: $metadata shows all fields. Test /EntitySet('ID') as two users (idor). A hidden tile is no protection.
- Parameters (RSPFPAR): login/no_automatic_user_sapstar=1, login/fails_to_user_lock up to 5, rsau/enable=1, auth/rfc_authority_check at least 1.

Proof: the request without a login, or the transaction with your account's roles; one record of the test system, shortened.
Do not report: a login page, /sap/public/info alone, a CVE from a port number.
Not run by osm's authors on a real SAP system: check paths and answers as you go.
