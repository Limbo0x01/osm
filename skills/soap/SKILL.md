---
name: soap
description: "SOAP and WSDL web service testing. Use when a target has ?wsdl, .asmx, .svc, a SOAPAction header, text/xml envelopes, WS-Security or old enterprise services."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# SOAP services

An old kind of API: every call is an XML envelope that names an operation. The description (WSDL) lists all operations, also those the
client never uses. Most finds are operations without a login check.

1. Get the description
   curl -s 'https://HOST/Service.asmx?wsdl' | xmllint --format - | grep -iE 'operation name|soapAction|targetNamespace|location='
   Also ?singleWsdl (.svc), the .asmx page itself, /services. If "location" names an inside host, keep using the public one.
2. First make one allowed call work. Until then no answer means anything. SOAP 1.1:
   curl -s 'https://HOST/Service.asmx' -H 'Content-Type: text/xml; charset=utf-8' -H 'SOAPAction: "http://tempuri.org/GetUser"' -d '<?xml version="1.0"?>
   <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
   <GetUser xmlns="http://tempuri.org/"><id>1</id></GetUser></s:Body></s:Envelope>'
   Take the namespace and the action from the WSDL. SOAP 1.2: envelope http://www.w3.org/2003/05/soap-envelope , no SOAPAction header but
   Content-Type: application/soap+xml; charset=utf-8; action="ACTION"
   python3 -m zeep 'URL?wsdl' lists the operations with their types, if zeep is installed.
3. Each operation that reads, without a login. Then with a normal user's login, then with ids of your second account (idor, admin-functions).
   Names with Get, List, Find, Export first. Ask before anything that creates, changes or deletes.
4. Action against body: the SOAPAction of an allowed operation with the body of a forbidden one, and the other way round. One part may check the
   header while another runs the body.
5. WS-Security, if the header has a <Security> part: leave it out; send an old message again after ten minutes; change the body and keep the signature.
   Signed parts that can be moved: saml-injection (signature wrapping).
6. Values: sql-injection and xpath-injection in the fields (write < as &lt; and & as &amp;), xxe in front of the envelope. SOAP forbids a DOCTYPE, but
   many parsers still take one.
7. Addresses: <wsa:ReplyTo> with an address of yours, or a product where users give a WSDL address (ssrf).

What the answers mean
- HTTP 500 with a <Fault> is the normal way to say no. Read faultstring.
  "security token" or "access denied": the check works. "did not recognize the value of HTTP Header SOAPAction", "namespace", "deserialize": your
  envelope is wrong, go back to step 2.
- A prefix that isn't declared (tns:GetUser without xmlns:tns) stops the parser before anything is tested. This makes a weak service look safe.
- An empty result with 200 may be "not found". Use an id that exists.

Least harm: no entity bombs, no loops over all ids. Two ids of your own are enough.

Proof
- The full request without a login, or as the lower user, and the data of your second test account in the answer. Next to it the same call
  refused or answered rightly, as a control.

Do not report
- A public WSDL, a Fault with a stack trace but no secret, old technology as such.

Fix
- Check the login and the role by the operation that really runs, not by the header. DOCTYPE off. Time stamp and nonce checked and remembered.

## Also: the client side in .NET
- .NET Framework clients built from a WSDL accept other addresses than http: soap:address location="file:///..." writes the request into a file, \\HOST\share sends the account's NTLM hash. Prove with a call to
  your own host only. Seen in Barracuda RMM, CVE-2025-34392.
