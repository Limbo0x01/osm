---
name: sql-server
description: "Microsoft SQL Server with a login: rights, impersonation, linked servers, TRUSTWORTHY databases, xp_cmdshell. Use when port 1433 is open and you have a database or domain account, or an app's connection string."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Microsoft SQL Server

The usual way up is a right somebody gave away, and links from one server to the next. Everything here reads; each step up is described, not done.
No login yet? open-databases. Injection in a web page? sql-injection, then these same questions.

Ask: nxc mssql H -u U -p P -q "QUERY"   (a domain account; --local-auth for a SQL login), or mssqlclient.py DOMAIN/U:P@H -windows-auth
In a connection string: Server, User Id, Password; "Integrated Security" means the service's own account.

1. Who am I?
   SELECT @@SERVERNAME, @@VERSION, SYSTEM_USER, USER_NAME(), IS_SRVROLEMEMBER('sysadmin')
   SELECT permission_name FROM fn_my_permissions(NULL,'SERVER')      CONTROL SERVER and ALTER ANY LOGIN are as good as sysadmin.
2. Which databases may I open?   SELECT name FROM sys.databases WHERE HAS_DBACCESS(name)=1
   "public" in the domain may log in to many servers: with Domain Users that is a finding if data is behind it.
3. May I act as somebody else?
   SELECT pr.name FROM sys.server_permissions p JOIN sys.server_principals pr ON p.major_id=pr.principal_id WHERE p.permission_name='IMPERSONATE' AND p.class=101
   Test (it ends with the query): EXECUTE AS LOGIN='NAME'; SELECT SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin'); REVERT
   Two hops are possible: ask the same question again inside.
4. Databases that are trusted:
   SELECT name, SUSER_SNAME(owner_sid) FROM sys.databases WHERE is_trustworthy_on=1 AND name<>'msdb'
   The owner is sysadmin and you are db_owner there (SELECT IS_ROLEMEMBER('db_owner') inside it) = you could become sysadmin. Show the three facts.
5. Linked servers:
   SELECT s.name, s.data_source, s.is_rpc_out_enabled, l.uses_self_credential, l.remote_name FROM sys.servers s LEFT JOIN sys.linked_logins l ON s.server_id=l.server_id WHERE s.is_linked=1
   Who are you over there?  SELECT * FROM OPENQUERY([NAME],'SELECT @@SERVERNAME, SYSTEM_USER, IS_SRVROLEMEMBER(''sysadmin'')')
   remote_name sa is the classic. The other server must be in the scope too: ask before the query. Chains A to B to C are common.
6. Commands: is it on?
   SELECT name, value_in_use FROM sys.configurations WHERE name IN ('xp_cmdshell','Ole Automation Procedures','clr enabled','external scripts enabled')
   As sysadmin one can switch it on: say so, don't. If it is on already and the user agrees: EXEC xp_cmdshell 'whoami', once.
   SELECT servicename, service_account FROM sys.dm_server_services      an administrator or a domain account there makes it worse.
7. Jobs with passwords in them: SELECT j.name, s.command FROM msdb.dbo.sysjobs j JOIN msdb.dbo.sysjobsteps s ON j.job_id=s.job_id   Mask them.
8. Any user may call xp_dirtree: it makes the server log in to another machine, whose owner then gets its hash. That needs a listener
   the server can reach, so from osm's sandbox only name the right.

Azure SQL and RDS: no xp_cmdshell, no sysadmin for customers; look at firewall rules and who is in db_owner.

Ask first: reading table contents beyond a count and column names. Find personal data by column names:
   SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE COLUMN_NAME LIKE '%pass%' OR COLUMN_NAME LIKE '%iban%'
Never: RECONFIGURE, a new login, adding yourself to sysadmin, dumping sys.sql_logins, guessing the password of sa (it can lock the app out).

Proof: the query and its one line: your login, then the stronger one it became, or the server it reached.
Do not report: port 1433 open, the version alone, an IMPERSONATE right on a login that can do no more than you.
Seen by defenders / fix: login failures 18456 in the error log, changes of xp_cmdshell as event 15457. Remove IMPERSONATE and TRUSTWORTHY, linked
servers with each user's own login, a service account without rights (gMSA), logins for groups that need them only.
