/*
MIT License

Copyright (c) 2012-present Digital Ruby, LLC - https://ipban.com

Tests for the default config and the recipes. None of these tests touch a firewall.
*/

using DigitalRuby.IPBanCore;

using NUnit.Framework;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml;

namespace DigitalRuby.IPBanTests
{
    [TestFixture]
    public class IPBanRecipeTests : IIPAddressEventHandler
    {
        // 9.9.9.9 is the remote ip address, 8.8.8.8 is other text in the line
        private const string Config = "ipban.config";
        private const string Win = "Recipes/Windows/LogFile/";
        private const string Linux = "Recipes/Linux/LogFile/";
        private const string Universal = "Recipes/Universal/";
        private const string Events = "Recipes/Windows/EventViewer/";
        private const string ConfigDir = "Recipes";

        private readonly List<IPAddressLogEvent> events = [];

        void IIPAddressEventHandler.AddIPAddressLogEvents(IEnumerable<IPAddressLogEvent> newEvents) => events.AddRange(newEvents);

        private static string ReadFile(string file) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, file)).Trim().TrimStart('\uFEFF');

        private static Regex GetRegex(string file, string id, bool success = false)
        {
            XmlDocument doc = new();
            doc.LoadXml(ReadFile(file));
            XmlNode node = doc.SelectSingleNode($"//LogFile[Id='{id}']/{(success ? "SuccessfulLoginRegex" : "FailedLoginRegex")}");
            Assert.That(node, Is.Not.Null, file + ", " + id);
            return IPBanRegexParser.ParseRegex(node.InnerText, true);
        }

        // ip addresses found, in order, using the same text format as the log file scanner
        private static string Parse(Regex regex, string text) => string.Join(",",
            IPBanRegexParser.GetIPAddressEventsFromRegex(regex, "\n" + text + "\n").Select(e => e.IPAddress ?? "null"));

        private const string Ts = "2026-01-01 00:00:00";
        private const string CustomLine = Ts + "Z, ipban failed login, ip address: 9.9.9.9, source: App, user: ";
        private const string ExchangeImap = "2018-10-08T15:09:27.508Z,00000000002A64E8,2,5.5.5.5:993,9.9.9.9:40016,";
        private const string ExchangeImapEnd = ",23,31,30,authenticate,plain,\"R=\"\"2 NO AUTHENTICATE failed.\"\";Msg=\"\"AuthFailed:LogonDenied,User: z\"\";ErrMsg=AuthFailed:LogonDenied\"";
        private const string ExchangeSmtp = "2020-04-01T13:13:03.129Z,SRV-XCH03\\External Relay,08D7D4D2EFBC3E30,10,192.168.2.101:10587,9.9.9.9:46676,";
        private const string NginxPre = "2022/04/15 14:29:08 [error] 9808#9932: *122064 ";
        private const string NginxPost = ", client: 9.9.9.9, server: localhost:80, request: \"GET / HTTP/1.1\", host: \"h\"";
        private const string FileZillaPre = "2024-04-17T20:50:00.101Z DI [Throttled Authenticator, FTP Session: 3636] Recording failed login for user ";
        private const string OldFileZilla = "(000175) 1/5/2022 19:04:11 PM - (not logged in) (9.9.9.9)> ";
        private const string Mercury = "T 20230422 003852 64427ce8 ";

        // default config, normal lines
        [TestCase(Config, "IPBanCustom_Linux", CustomLine + "bob", "9.9.9.9")]
        [TestCase(Config, "IPBanCustom_Windows", CustomLine + "bob\n" + CustomLine + "joe", "9.9.9.9,9.9.9.9")]
        [TestCase(Config, "IPBanCustom_Windows", CustomLine + "\n" + CustomLine + "joe", "9.9.9.9,9.9.9.9")]
        [TestCase(Config, "IPBanCustom_Windows", "INFO " + CustomLine + "bob", "9.9.9.9")]
        [TestCase(Config, "MSExchange_Windows", ExchangeImap + "a@b.com" + ExchangeImapEnd, "9.9.9.9")]
        [TestCase(Config, "MSExchange_Windows", ExchangeSmtp + "*,,Inbound AUTH LOGIN failed because of LogonDenied\n" + ExchangeSmtp + "*,,User Name: a@b.com", "9.9.9.9")]
        [TestCase(Config, "MSExchange_Windows", ExchangeSmtp + ">,504 5.7.4 Unrecognized authentication type,", "9.9.9.9")]
        [TestCase(Config, "MailEnable_Windows", "09/01/20 00:00:19\tSMTP-IN\t6468E5679CDC4F53AFB8064FA9FA29E6.MAI\t2816\t9.9.9.9\tAUTH\tdmNjMjAxOQ==\t535 Invalid Username or Password\t34\t14\tuser.name@domain.com\t", "9.9.9.9")]
        [TestCase(Config, "MailEnable_Windows", "05/24/21 00:02:38\tIMAP-IN\t\t3404\t9.9.9.9\tLOGIN\tLOGIN \"user@domain.com\" \"********\"\t001 NO LOGIN Failed - Invalid username or password.\t53\t42\t", "9.9.9.9")]
        [TestCase(Config, "Apache_Log", "9.9.9.9 - - [03/Sep/2023:04:02:07 +0100] \"GET /private HTTP/1.1\" 403 196 \"-\" \"UA\"", "9.9.9.9")]
        [TestCase(Config, "Apache_Log", "9.9.9.9 - - [03/Sep/2023:04:02:07 +0100] \"-\" 400 -", "9.9.9.9")]
        [TestCase(Config, "Apache_Log", "9.9.9.9 - - [03/Sep/2023:04:02:07 +0100] \"GET / HTTP/1.1\" 200 196", "")]
        [TestCase(Config, "RDWeb_IIS", Ts + " 1.2.3.4 POST /RDWeb/Pages/en-US/login.aspx - 443 - 9.9.9.9 - - 200 0 0 391", "9.9.9.9")]
        // default config, other values
        [TestCase(Config, "IPBanCustom_Linux", CustomLine + "x ipban failed login, ip address: 8.8.8.8, source: a, user: b", "9.9.9.9")]
        [TestCase(Config, "IPBanCustom_Windows", CustomLine + "x ipban failed login, ip address: 8.8.8.8, source: a, user: b", "9.9.9.9")]
        [TestCase(Config, "MSExchange_Windows", ExchangeImap + "DOM\\bob" + ExchangeImapEnd, "9.9.9.9")]
        [TestCase(Config, "MSExchange_Windows", ExchangeImap + "\"a\\b,1,2,3,8.8.8.8,z\"" + ExchangeImapEnd, "9.9.9.9")]
        [TestCase(Config, "MailEnable_Windows", "05/24/21 00:02:38\tIMAP-IN\t\t3404\t9.9.9.9\t8.8.8.8\tfoo denied access x\t001 BAD\t53\t42\t", "9.9.9.9")]
        [TestCase(Config, "MailEnable_Windows", "05/24/21 00:02:38\tSMTP-IN\t\t3404\t9.9.9.9\t8.8.8.8\ta b\t535 Invalid Username or Password\t53\t42\tx", "")]
        [TestCase(Config, "RDWeb_IIS", Ts + " 1.2.3.4 GET / - 443 - 9.9.9.9 z" + Ts + "\u00a0x\u00a0POST\u00a0/RDWeb/Pages/a/login.aspx\u00a0-\u00a01\u00a0-\u00a08.8.8.8\u00a0 - 200 0 0 1", "")]
        [TestCase(Config, "SSH_Linux", "Feb 21 08:35:22 h sshd[57]: Failed password for invalid user a from 8.8.8.8 port 1 ssh2 from 9.9.9.9 port 29160 ssh2", "9.9.9.9")]
        [TestCase(Config, "SSH_Linux", "Feb 21 08:35:22 h sshd[57]: Invalid user a from 8.8.8.8 port 1 from 9.9.9.9 port 29160", "9.9.9.9")]
        [TestCase(Config, "SSH_Linux", "Feb 21 08:35:22 h sshd[57]: Connection closed by invalid user root 8.8.8.8 port 22 [preauth] 9.9.9.9 port 29160 [preauth]", "9.9.9.9")]
        [TestCase(Config, "SmarterMail_Windows", "00:00:01 [9.9.9.9][123] cmd: EHLO [8.8.8.8][1] login failed", "9.9.9.9")]
        // recipes, normal lines
        [TestCase(Win + "Nginx.xml", "Nginx", NginxPre + "user \"user\" was not found in \"C:\\NGINX\\.htpasswd\"" + NginxPost, "9.9.9.9")]
        [TestCase(Win + "Nginx.xml", "Nginx", NginxPre + "user \"admin\": password mismatch" + NginxPost, "9.9.9.9")]
        [TestCase(Win + "Nginx.xml", "Nginx", NginxPre + "CreateFile() \"C:\\nginx/html/x.php\" failed (2: The system cannot find the file specified)" + NginxPost, "9.9.9.9")]
        [TestCase(Win + "Nginx.xml", "Nginx", NginxPre + "\"C:\\nginx/html/x/index.html\" is not found (3: The system cannot find the path specified)" + NginxPost, "9.9.9.9")]
        [TestCase(Win + "ApacheErrors.xml", "ApacheErrors", "[Fri Sep 09 10:42:29.902022 2011] [core:error] [pid 1:tid 2] [client 9.9.9.9:72] File does not exist: /x", "9.9.9.9")]
        [TestCase(Win + "ApacheErrors.xml", "ApacheErrors", "[Fri Sep 09 10:42:29.902022 2011] [core:error] [pid 1:tid 2] (OS 5)Access is denied.  : [client 2001:db8::1:7244] x", "2001:db8::1")]
        [TestCase(Win + "QBitTorrent.xml", "QBitTorrent", "(W) 2024-01-01T00:00:00 - WebAPI login failure. Reason: invalid credentials, attempt count: 1, IP: 9.9.9.9, username: bob", "9.9.9.9")]
        [TestCase(Win + "Jellyfin.xml", "Jellyfin", "[2021-01-01 19:08:02.384 +01:00] [INF] [101] U: Authentication request for \"bob\" has been denied (IP: \"9.9.9.9\").", "9.9.9.9", TestName = "FailedLogins_Jellyfin")]
        [TestCase(Win + "Filezilla.xml", "Filezilla", FileZillaPre + "root from IP 9.9.9.9.", "9.9.9.9")]
        [TestCase(Win + "Filezilla.xml", "Filezilla", OldFileZilla + "331 Password required for www\n" + OldFileZilla + "PASS www\n" + OldFileZilla + "530 Login or password incorrect!", "9.9.9.9")]
        [TestCase(Win + "Filezilla.xml", "Filezilla", "(007069) 19.06.2024 01:03:09 - (not logged in) (9.9.9.9)> 500 Syntax error, command unrecognized.", "9.9.9.9")]
        [TestCase(Win + "Mediawiki.xml", "Mediawiki", Ts + " MachineName db: FAIL user=Some Body ip=9.9.9.9\n" + Ts + " MachineName db: ATTEMPT user= ip=9.9.9.9", "9.9.9.9,9.9.9.9")]
        [TestCase(Win + "Plesk.xml", "Plesk", Ts + " ERR panel [Action Log] Failed login attempt with login '<invalid>' from IP 9.9.9.9", "9.9.9.9")]
        [TestCase(Win + "Plesk.xml", "Plesk", "[2023-09-06 14:58:59.563] 73515:64f893b382232 ERR [extension/rest-api] [Action Log] Failed login attempt with login '<invalid>' from IP 9.9.9.9", "9.9.9.9")]
        [TestCase(Win + "SFTPGo.xml", "Sftpgo", "{\"level\":\"debug\",\"time\":\"t\",\"sender\":\"connection_failed\",\"client_ip\":\"9.9.9.9\",\"username\":\"admin\",\"login_type\":\"password\",\"protocol\":\"SSH\",\"error\":\"invalid credentials\"}", "9.9.9.9")]
        [TestCase(Win + "SFTPGo.xml", "Sftpgo", "{\"level\":\"debug\",\"time\":\"t\",\"sender\":\"connection_failed\",\"client_ip\":\"9.9.9.9\",\"username\":\"a\\\"b\",\"login_type\":\"password\",\"protocol\":\"SSH\",\"error\":\"not found: x\"}", "9.9.9.9")]
        [TestCase(Win + "Openvpn_tls_auth.xml", "Openvpn_tls_auth", Ts + " 9.9.9.9:5555 WARNING: Bad encapsulated packet length from peer (18245)", "9.9.9.9")]
        [TestCase(Win + "MercuryMail.xml", "MercuryMail", Mercury + "Connection from 9.9.9.9\n" + Mercury + "ehlo X\n" + Mercury + "Rset\n" + Mercury + "Mail from:<bad@bad.it>\nT 20230422 003853 64427ce8 RCPT to:<bad@bad.it>\nE 20230422 003853 64427ce8 Relay attempt by 9.9.9.9: from <bad@bad.it> to <bad@bad.it>.\n" + Mercury + "QUIT\n" + Mercury + "Connection closed with 9.9.9.9, 1 sec. elapsed.", "9.9.9.9")]
        [TestCase(Win + "MercuryMail.xml", "MercuryMail", Mercury + "Connection from 9.9.9.9\n" + Mercury + "MGLNDD_2.3.4.5_587\n" + Mercury + "Connection closed with 9.9.9.9, 0 sec. elapsed.", "")]
        [TestCase(Win + "MercuryMail.xml", "MercuryMail", Mercury + "Connection from 9.9.9.9\n" + Mercury + "EHLO User\n" + Mercury + "QUIT\n" + Mercury + "Connection closed with 9.9.9.9, 0 sec. elapsed.", "")]
        [TestCase(Win + "IIS_FTP.xml", "IIS_FTP", Ts + " 9.9.9.9 - 6.7.8.9 21 USER bob 331 0 0 aaaa -\n" + Ts + " 9.9.9.9 - 6.7.8.9 21 PASS *** 530 1326 41 aaaa -", "9.9.9.9")]
        [TestCase(Win + "AxigenMailServer.xml", "AxigenMailServer", "2021-03-13 21:48:06 +0100 02 Server2019 SMTP-IN:00004CFF: Authentication error for user 'notexists@domain.com': Account not found locally\n2021-03-13 21:48:06 +0100 08 Server2019 SMTP-IN:00004CFF: closing session from [9.9.9.9:51979]", "9.9.9.9")]
        [TestCase(Win + "SolarWinds.xml", "SolarWinds", "2022-02-15 13:25:32,941 [7] INFO  SolarWinds.Sftp.Service.Listener - LogonFail Unknown Authentication failed for user username from IP 9.9.9.9; bad username or password.", "9.9.9.9")]
        [TestCase(Universal + "MyWorkDrive.xml", "MyWorkDrive", "<Log><Date>2020-12-24 16:36:08</Date><Username>username</Username><IPAddress>9.9.9.9</IPAddress><Message>Login (Web) - failure - https://url.com</Message><URL>https://url.com</URL></Log>", "9.9.9.9")]
        [TestCase(Universal + "Roundcube.xml", "Roundcube", "[26-Jun-2022 22:35:29 -0400]: <l1c5v40i> Failed login for account@domain.com from 9.9.9.9 in session a1b2c3d4e5f6 (error: 0)", "9.9.9.9")]
        [TestCase(Universal + "Filerun.xml", "Filerun", "2022-06-29 14:03:53-0400 - 9.9.9.9 - Username - Invalid username or password - WRONG_PASS", "9.9.9.9")]
        [TestCase(Linux + "MSSQL.xml", "MSSQL", "Aug  1 00:00:00 h sqlservr[1]: 2024-08-01 00:00:00.12 Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 9.9.9.9]", "9.9.9.9")]
        [TestCase(Linux + "ZimbraPostfix.xml", "ZimbraPostfix", "Aug 31 11:04:14 webmail postfix/smtpd[14202]: warning: unknown[9.9.9.9]: SASL LOGIN authentication failed: authentication failure", "9.9.9.9")]
        [TestCase(Linux + "ZimbraPostfix.xml", "ZimbraPostfix", "Dec  9 00:54:01 webmail postfix/smtps/smtpd[971784]: warning: h.net[9.9.9.9]: SASL PLAIN authentication failed: authentication failure", "9.9.9.9")]
        [TestCase(Linux + "Apache.xml", "Apache", "9.9.9.9 - - [03/Sep/2023:04:02:07 +0100] \"POST /EWS/Exchange.asmx HTTP/1.1\" 404 196 \"-\" \"UA\"", "9.9.9.9")]
        [TestCase(Linux + "Apache.xml", "Apache", "9.9.9.9 - - [03/Sep/2023:04:02:07 +0100] \"GET /index.html HTTP/1.1\" 404 196 \"-\" \"UA\"", "")]
        [TestCase(Win + "Caddy.xml", "Caddy", "{\"level\":\"warn\",\"ts\":\"2024-09-17T22:18:49.159+0200\",\"logger\":\"security\",\"msg\":\"password authentication failed\",\"session_id\":\"a\",\"src_ip\":\"9.9.9.9\",\"src_conn_ip\":\"1.2.3.0\",\"checkpoint_name\":\"Authenticate with password\"}", "9.9.9.9")]
        [TestCase(Win + "Fortigate.xml", "Fortigate", "date=2026-02-09 time=09:42:11 devname=d devid=123 tz=\"-0700\" level=\"alert\" vd=\"root\" logdesc=\"Admin login failed\" sn=\"0\" user=\"bob\" ui=\"https(9.9.9.9)\" method=\"https\" srcip=9.9.9.9 dstip=1.1.7.7 action=\"login\" status=\"x\" reason=\"name_invalid\" msg=\"Administrator bob login failed from https(9.9.9.9) because of invalid user name\"", "9.9.9.9")]
        [TestCase(Win + "Fortigate.xml", "Fortigate", "date=2026-02-09 time=09:42:11 devname=d devid=123 tz=\"-0700\" level=\"alert\" vd=\"root\" logdesc=\"Admin login failed\" sn=\"0\" user=\"x srcip=8.8.8.8 reason=\"y\"\" ui=\"https(9.9.9.9)\" method=\"https\" srcip=9.9.9.9 dstip=1.1.7.7 action=\"login\" status=\"x\" reason=\"name_invalid\" msg=\"Administrator x srcip=8.8.8.8 reason=\"y\" login failed from https(9.9.9.9) because of invalid user name\"", "")]
        [TestCase(Win + "Fortigate.xml", "Fortigate", "date=2026-02-09 time=09:42:11 devname=d devid=123 tz=\"-0700\" level=\"alert\" vd=\"root\" logdesc=\"Admin login successful\" sn=\"0\" user=\"bob\" ui=\"https(9.9.9.9)\" method=\"https\" srcip=9.9.9.9 dstip=1.1.7.7 action=\"login\" status=\"x\" reason=\"name_invalid\" msg=\"Administrator bob login failed from https(9.9.9.9) because of invalid user name\"", "")]
        [TestCase(Win + "IIS.xml", "IIS", "2022-03-22 00:00:01 1.2.3.4 POST /admin/ - 443 - 9.9.9.9 Mozilla/5.0+(X11) - 404 5 0 1445 792 15", "9.9.9.9")]
        [TestCase(Win + "IIS.xml", "IIS", "2026-12-13 00:20:53 1.2.3.4 GET /.env X-ARR-CACHE-HIT=0&SERVER-STATUS=404 443 - 9.9.9.9 Mozilla/5.0+(X11) - 404 0 0 1245 562 15", "9.9.9.9")]
        [TestCase(Win + "IIS.xml", "IIS", "2022-03-22 00:00:01 1.2.3.4 GET /x - 443 - 9.9.9.9 Mozilla/5.0+(X11) https://a.com/ 404 5 0 1445 792 15", "")]
        [TestCase(Win + "KerioConnect.xml", "KerioConnect", "[19/Jul/2023 06:46:21] SMTP: User a@b.com doesn't exist. Attempt from IP address 9.9.9.9.", "9.9.9.9")]
        [TestCase(Win + "IIS_RDWeb.xml", "IIS_RDWeb", "2024-11-06 17:43:23 10.1.11.1 POST /RDWeb/Pages/en-US/login.aspx - 443 - 9.9.9.9 Mozilla/5.0 - 200 0 0 103", "9.9.9.9")]
        // recipes, other values
        [TestCase(Win + "MalwareBytes.xml", "MalwareBytes", "05/31/17\t\" 14:44:28.246\"\t3580062\t1848\t1218\tINFO\tMWACControllerCOM\tCMWACController::WebsiteBlockedNotificationCallback\t\"MWACController.cpp\"\t925\t\"Malicious Website Protection, ipblocklist, 9.9.9.9, , 2977, Outbound, C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\InstallUtil.exe\"", "")]
        [TestCase(Win + "MalwareBytes.xml", "MalwareBytes", "05/31/17\t\" 14:44:28.246\"\t1\t2\t3\tINFO\tx\ty\t\"z\"\t925\t\"Connection blocked! Port=1, Address=9.9.9.9, Outbound\"", "")]
        [TestCase(Win + "SolarWinds.xml", "SolarWinds", "2022-02-15 13:25:32,941 [7] INFO  SolarWinds.Sftp.Service.Listener - LogonFail Unknown Authentication failed for user x from IP 8.8.8.8; bad username or password. from IP 9.9.9.9; bad username or password.", "")]
        [TestCase(Win + "Nginx.xml", "Nginx", NginxPre + "user \"user\" was not found in \"C:\\x\"" + NginxPost + ", referrer: \"x client: 8.8.8.8, \"", "9.9.9.9")]
        [TestCase(Win + "ApacheErrors.xml", "ApacheErrors", "[Fri Sep 09 10:42:29.902022 2011] [core:error] [pid 1] [client 9.9.9.9:72] File does not exist: /x, referer: a [client 8.8.8.8:1]", "9.9.9.9")]
        [TestCase(Win + "QBitTorrent.xml", "QBitTorrent", "(W) 2024-01-01T00:00:00 - WebAPI login failure. Reason: invalid credentials, attempt count: 1, IP: 9.9.9.9, username: x IP: 8.8.8.8, username: y", "9.9.9.9")]
        [TestCase(Win + "Jellyfin.xml", "Jellyfin", "[2021-01-01 19:08:02.384 +01:00] [INF] [101] U: Authentication request for \"xxx\" has been denied (IP: \"8.8.8.8\"),\" has been denied (IP: \"9.9.9.9\").", "9.9.9.9", TestName = "FailedLogins_Jellyfin_OtherValues")]
        [TestCase(Win + "Filezilla.xml", "Filezilla", FileZillaPre + "x Recording failed login for user y from IP 8.8.8.8 from IP 9.9.9.9.", "9.9.9.9")]
        [TestCase(Win + "Filezilla.xml", "Filezilla", OldFileZilla + "331 Password required for x (8.8.8.8)> 331 Password required for y\n" + OldFileZilla + "PASS www\n" + OldFileZilla + "530 Login or password incorrect!", "9.9.9.9")]
        [TestCase(Win + "Mediawiki.xml", "Mediawiki", Ts + " M db: FAIL user=x ip=8.8.8.8 ip=9.9.9.9", "9.9.9.9")]
        [TestCase(Win + "Plesk.xml", "Plesk", Ts + " ERR panel [Action Log] Failed login attempt with login 'x' from IP 8.8.8.8 ' from IP 9.9.9.9", "9.9.9.9")]
        [TestCase(Win + "Openvpn_tls_auth.xml", "Openvpn_tls_auth", Ts + " TLS Error: cannot locate HMAC in incoming packet from [AF_INET]8.8.8.8:53", "")]
        [TestCase(Win + "MsDns.xml", "MsDns", "1/14/2024 10:15:52 AM 1720 PACKET  000001ABCBA8C4D0 UDP Snd 8.8.8.8    6139 R Q [0281   D  SERVFAIL] TXT    (5)cisco(3)com(0)", "")]
        [TestCase(Win + "MsDns.xml", "MsDns", "1/14/2024 10:15:52 AM 1720 PACKET  000001ABCBA8C4D0 TCP Snd 9.9.9.9    6139 R Q [0281   D  SERVFAIL] TXT    (5)cisco(3)com(0)", "9.9.9.9")]
        [TestCase(Win + "MercuryMail.xml", "MercuryMail", Mercury + "Connection from 9.9.9.9\n" + Mercury + "Connection from 8.8.8.8\n" + Mercury + "Mail from:<a@b>\nE 1 1 64427ce8 Relay attempt by 9.9.9.9: from <a@b> to <c@d>.", "9.9.9.9")]
        [TestCase(Win + "IIS_FTP.xml", "IIS_FTP", Ts + " 8.8.8.8 - 6.7.8.9 21 USER good 331 0 0 aaaa -\n" + Ts + " 9.9.9.9 - 6.7.8.9 21 USER bad 331 0 0 bbbb -\n" + Ts + " 9.9.9.9 - 6.7.8.9 21 PASS *** 530 1326 41 bbbb -\n" + Ts + " 8.8.8.8 good 6.7.8.9 21 PASS *** 230 0 0 aaaa /", "9.9.9.9")]
        [TestCase(Win + "AxigenMailServer.xml", "AxigenMailServer", "2021-03-13 21:48:06 +0100 02 S SMTP-IN:00004CFF: Authentication error for user 'x': Invalid password\n2021-03-13 21:48:06 +0100 08 S IMAP:00004CFE: Closing connection from [8.8.8.8:1]\n2021-03-13 21:48:06 +0100 08 S SMTP-IN:00004CFF: Closing session from [9.9.9.9:1]", "9.9.9.9")]
        [TestCase(Universal + "Roundcube.xml", "Roundcube", "[26-Jun-2022 22:35:29 -0400]: <l1> Failed login for x Failed login for y from 8.8.8.8 from 9.9.9.9 in session a (error: 0)", "")]
        [TestCase(Universal + "Roundcube.xml", "Roundcube", "[26-Jun-2022 22:35:29 -0400]: <l1> Failed login for bob from 9.9.9.9(X-Forwarded-For: x from 8.8.8.8(y) in session a (error: 0)", "9.9.9.9")]
        [TestCase(Universal + "Filerun.xml", "Filerun", "2022-06-29 14:03:53-0400 - 9.9.9.9 - 8.8.8.8 - x - Invalid username or password - WRONG_PASS", "9.9.9.9")]
        [TestCase(Linux + "MSSQL.xml", "MSSQL", "Aug  1 00:00:00 h sqlservr[1]: Login failed for user 'x'. Reason: Password did not match [CLIENT: 8.8.8.8]'. Reason: Could not find a login matching the name provided. [CLIENT: 9.9.9.9]", "9.9.9.9")]
        public void FailedLogins(string file, string id, string text, string expected)
        {
            Assert.That(Parse(GetRegex(file, id), text), Is.EqualTo(expected));
        }

        [TestCase(Config, "IPBanCustom_Linux", Ts + "Z, ipban success login, ip address: 9.9.9.9, source: App, user: bob", "9.9.9.9")]
        [TestCase(Config, "IPBanCustom_Linux", CustomLine + "x ipban success login, ip address: 9.9.9.9, source: a, user: b", "")]
        [TestCase(Win + "QBitTorrent.xml", "QBitTorrent", "(N) 2024-01-01T00:00:00 - WebAPI login success. IP: 9.9.9.9", "9.9.9.9")]
        [TestCase(Win + "QBitTorrent.xml", "QBitTorrent", "(W) 2024-01-01T00:00:00 - WebAPI login failure. Reason: x, attempt count: 1, IP: 9.9.9.9, username: x t - WebAPI login success. IP: 9.9.9.9", "")]
        [TestCase(Win + "Filezilla.xml", "Filezilla", "2024-04-17T20:48:58.788Z << [FTP Session 3635 9.9.9.9 root] 230 Login successful.", "9.9.9.9")]
        [TestCase(Win + "Filezilla.xml", "Filezilla", "(000487) 12/21/2021 14:07:08 PM - username (9.9.9.9)> 230 Logged on", "9.9.9.9")]
        [TestCase(Win + "Mediawiki.xml", "Mediawiki", Ts + " M db: SUCCESS user=Bob ip=9.9.9.9", "9.9.9.9")]
        [TestCase(Win + "IIS_FTP.xml", "IIS_FTP", Ts + " 9.9.9.9 - 6.7.8.9 21 USER bob 331 0 0 aaaa -\n" + Ts + " 9.9.9.9 D\\bob 6.7.8.9 21 PASS *** 230 0 0 aaaa /", "9.9.9.9")]
        [TestCase(Win + "AxigenMailServer.xml", "AxigenMailServer", "2021-03-14 18:08:05 +0100 08 Server2019 IMAP:000056A7: [192.168.1.100:143] connection accepted from [9.9.9.9:52339]\n2021-03-14 18:08:05 +0100 08 Server2019 IMAP:000056A7: User [exists@domain.com] successfully authorized!", "9.9.9.9")]
        [TestCase(Win + "IIS_RDWeb.xml", "IIS_RDWeb", "2024-11-06 17:43:23 10.1.11.1 GET /RDWeb/FeedLogin/WebFeedLogin.aspx - 443 domain\\user 9.9.9.9 TSWorkspace/2.0 - 200 0 0 103", "9.9.9.9")]
        [TestCase(Universal + "Roundcube.xml", "Roundcube", "[26-Jun-2022 22:36:03 -0400]: <9lrf6mbl> Successful login for account@domain.com (ID: 3) from 9.9.9.9 in session a1b2c3d4e5f6", "9.9.9.9")]
        [TestCase(Universal + "Filerun.xml", "Filerun", "2022-06-29 14:28:47-0400 Successful login from 9.9.9.9", "9.9.9.9")]
        [TestCase(Universal + "MyWorkDrive.xml", "MyWorkDrive", "<Log><Date>2020-12-24 16:36:08</Date><Username>u</Username><IPAddress>9.9.9.9</IPAddress><Message>Login (Web) - success - https://url.com</Message><URL>https://url.com</URL></Log>", "9.9.9.9")]
        [TestCase(Win + "Fortigate.xml", "Fortigate", "date=2026-02-09 time=09:42:11 devname=d devid=123 tz=\"-0700\" level=\"alert\" vd=\"root\" logdesc=\"Admin login successful\" sn=\"0\" user=\"bob\" ui=\"https(9.9.9.9)\" method=\"https\" srcip=9.9.9.9 dstip=1.1.7.7 action=\"login\" status=\"x\" reason=\"name_invalid\" msg=\"Administrator bob login failed from https(9.9.9.9) because of invalid user name\"", "9.9.9.9")]
        [TestCase(Win + "IIS.xml", "IIS", "2024-06-28 00:48:01 1.2.3.4 POST /owa/auth.owa &encoding=; 443 a@b.net 9.9.9.9 Mozilla/5.0 https://m/owa/auth/logon.aspx?reason=0 302 0 0 212 https://m/owa/auth/logon.aspx?reason=0", "9.9.9.9")]
        [TestCase(Win + "RRAS.xml", "RRAS", "\"CPU123\",\"RAS\",06/18/2024,14:45:48,4,\"bob\",,\"192.168.180.4\",\"9.9.9.9\",,\"192.168.180.52\",\"CPU123\",\"192.168.180.4\",9,\"Microsoft Routing and Remote Access Service Policy\",1,,,\"MSRAS-0-CPU123\",\"CPU123.20\"", "9.9.9.9")]
        public void SuccessfulLogins(string file, string id, string text, string expected)
        {
            Assert.That(Parse(GetRegex(file, id, true), text), Is.EqualTo(expected));
        }

        /// <summary>
        /// Lines in the format of the actual programs, with the user name and timestamp
        /// </summary>
        [TestCase("CoreFTP", false, "[20181108 13:01:25] [9.9.9.9] password sent, failed...", null, "2018-11-08 13:01:25")]
        [TestCase("CoreFTP", false, "[#1] [20181108 13:01:25] [9.9.9.9] password sent, failed...", null, "2018-11-08 13:01:25")]
        [TestCase("CoreFTP", true, "[20181108 13:01:25] [9.9.9.9] user 'username' sent\n[20181108 13:01:25] [9.9.9.9] USER-PASS (username) success\n[20181108 13:01:25] [9.9.9.9] user (username) granted access", "username", "2018-11-08 13:01:25")]
        [TestCase("CoreFTP", true, "[#1] [20170325 13:17:46] [9.9.9.9] USER-PASS (username) success", "username", "2017-03-25 13:17:46")]
        [TestCase("JoomlaErrors", false, "2017-04-19T14:50:09+00:00\tINFO 9.9.9.9\tjoomlafailure\tUsername and password do not match or you do not have an account yet.", null, "2017-04-19 14:50:09Z")]
        [TestCase("JoomlaErrors", false, "2021-08-24T13:47:54+00:00\tINFO 9.9.9.9\tjoomlafailure\tUsername and password do not match or you do not have an account yet. (\"admin\")", "admin", "2021-08-24 13:47:54Z")]
        [TestCase("JoomlaErrors", false, "2021-08-24T13:47:54+00:00\tINFO 9.9.9.9\tjoomlafailure\tUsername and password do not match or you do not have an account yet. (\"x1 INFO 8.8.8.8 joomlafailure y\")", "x1 INFO 8.8.8.8 joomlafailure y", "2021-08-24 13:47:54Z")]
        [TestCase("JoomlaErrors", false, "2017-04-19T14:50:09+00:00\tINFO 9.9.9.9\tjoomlafailure\tEmpty password not allowed.", null, "2017-04-19 14:50:09Z")]
        [TestCase("MalwareBytes", false, "05/31/17\t\" 14:44:28.246\"\t3580062\t1848\t1218\tINFO\tMWACControllerCOM\tCMWACController::WebsiteBlockedNotificationCallback\t\"MWACController.cpp\"\t925\t\"Malicious Website Protection, ipblocklist, 9.9.9.9, , 3389, Inbound, C:\\Windows\\System32\\svchost.exe\"", null, "2017-05-31 14:44:28")]
        [TestCase("MalwareBytes", false, "05/31/17\t\" 14:44:28.246\"\t3580062\t1848\t1218\tINFO\tx\ty\t\"z\"\t925\t\"Connection blocked! Port=1, Address=9.9.9.9, x\"", null, "2017-05-31 14:44:28")]
        [TestCase("OpenVPN", false, "2024-01-01 10:11:12 9.9.9.9:38631 TLS Auth Error: Auth Username/Password verification failed for peer", null, "2024-01-01 10:11:12")]
        [TestCase("OpenVPN", false, "2024-01-01 10:11:12 client/9.9.9.9:38631 TLS Auth Error: Auth Username/Password verification failed for peer", null, "2024-01-01 10:11:12")]
        [TestCase("OpenVPN", true, "2024-01-01 10:11:12 9.9.9.9:38631 TLS: Username/Password authentication succeeded for username 'username' ", "username", "2024-01-01 10:11:12")]
        [TestCase("OpenVPN", true, "2024-01-01 10:11:12 client/9.9.9.9:38631 TLS: Username/Password authentication succeeded for username 'username' [CN SET]", "username", "2024-01-01 10:11:12")]
        [TestCase("SimpleDNS", false, "*** Warning: IP address 9.9.9.9 blocked (more than 30 requests per second)", null, null)]
        [TestCase("SimpleDNS", false, "*** Warning: IP address 9.9.9.9 blocked (more than 30 DNS requests per second)", null, null)]
        [TestCase("Sonarr", false, "2024-01-01 10:11:12.1|Warn|Auth|Auth-Failure ip 9.9.9.9 username 'username'", "username", "2024-01-01 10:11:12.1")]
        [TestCase("Sonarr", false, "2024-01-01 10:11:12.1|Warn|Auth|Auth-Failure ip 9.9.9.9 username 'first last'", "first last", "2024-01-01 10:11:12.1")]
        [TestCase("Sonarr", true, "2024-01-01 10:11:12.1|Debug|Auth|Auth-Success ip 9.9.9.9 username 'username'", "username", "2024-01-01 10:11:12.1")]
        public void ProgramLines(string id, bool success, string text, string userName, string timestamp) =>
            CheckLine(Win + id + ".xml", success, text, userName, timestamp);

        /// <summary>
        /// Remote control programs, with the user name and timestamp
        /// </summary>
        [TestCase(Universal + "MeshCentral.xml", false, "Jan  5 10:11:12 meshcentral https[1234]: Failed password for bob from 9.9.9.9 port 55123", "bob", null)]
        [TestCase(Universal + "MeshCentral.xml", false, "Jan  5 10:11:12 meshcentral https[1234]: Failed 2FA for bob from 9.9.9.9 port 55123", "bob", null)]
        [TestCase(Universal + "MeshCentral.xml", false, "Jan  5 10:11:12 meshcentral https[1234]: Failed password for x from 8.8.8.8 port 1 from 9.9.9.9 port 55123", "x from 8.8.8.8 port 1", null)]
        [TestCase(Universal + "MeshCentral.xml", true, "Jan  5 10:11:12 meshcentral https[1234]: Accepted password for bob from 9.9.9.9 port 55123", "bob", null)]
        [TestCase(Universal + "Guacamole.xml", false, "12:57:32.907 [http-nio-8080-exec-10] WARN  o.a.g.r.auth.AuthenticationService - Authentication attempt from 9.9.9.9 for user \"guacadmin\" failed.", "guacadmin", null)]
        [TestCase(Universal + "Guacamole.xml", false, "apr 16, 2013 8:32:28 AM org.slf4j.impl.JCLLoggerAdapter warn\nWARNING: Authentication attempt from 9.9.9.9 for user \"pippo\" failed.", "pippo", null)]
        [TestCase(Universal + "Guacamole.xml", false, "12:57:32.907 [http-nio-8080-exec-10] WARN  o.a.g.event.EventLoggingListener - Authentication attempt from 9.9.9.9 for user \"guacadmin\" failed: Permission Denied. (rejected by \"mysql\")", "guacadmin", null)]
        [TestCase(Universal + "Guacamole.xml", false, "12:57:32.907 [http-nio-8080-exec-10] WARN  o.a.g.event.EventLoggingListener - Authentication attempt from [8.8.8.8, 9.9.9.9] for user \"guacadmin\" failed: Permission Denied.", "guacadmin", null)]
        [TestCase(Universal + "Guacamole.xml", false, "12:57:32.907 [http-nio-8080-exec-10] WARN  o.a.g.event.EventLoggingListener - Authentication attempt from 9.9.9.9 for user \"x Authentication attempt from 8.8.8.8 for user y\" failed: Permission Denied.", "x Authentication attempt from 8.8.8.8 for user y", null)]
        [TestCase(Universal + "Guacamole.xml", true, "12:57:32.907 [http-nio-8080-exec-10] INFO  o.a.g.event.EventLoggingListener - User \"bob\" (authenticated by \"mysql\") successfully authenticated from 9.9.9.9", "bob", null)]
        [TestCase(Universal + "Guacamole.xml", true, "12:57:32.907 [http-nio-8080-exec-10] INFO  o.a.g.event.EventLoggingListener - User \"bob\" (authenticated by \"mysql\") successfully authenticated from [8.8.8.8, 9.9.9.9]", "bob", null)]
        [TestCase(Universal + "RustDeskApi.xml", false, "[2026-01-05 10:11:12] [WARN] Login Fail: UsernameOrPasswordError 9.9.9.9 8.8.8.8", null, "2026-01-05 10:11:12")]
        [TestCase(Universal + "RustDeskApi.xml", false, "[2026-01-05 10:11:12] [WARN] Login Fail: ParamsError 9.9.9.9 9.9.9.9 (/app/http/controller/api/login.go:44 http.Login)", null, "2026-01-05 10:11:12")]
        [TestCase(Universal + "NoMachine.xml", false, "2026-01-05 10:11:12 123 456.789 1234 NXSERVER ERROR! Authentication with 'NX-password' from host '9.9.9.9' failed. Error is 'Wrong password or login'.", null, "2026-01-05 10:11:12")]
        [TestCase(Universal + "SimpleHelp.xml", false, "Technician attempted failed login:\nUsername: bob\nGroup: N/A\nIPAddress: 9.9.9.9\nDate: 1/5/26", "bob", null)]
        [TestCase(Universal + "SimpleHelp.xml", false, "Technician attempted failed login:\nUsername: IPAddress: 8.8.8.8\nGroup: N/A\nIPAddress: 9.9.9.9\nDate: 1/5/26", "IPAddress: 8.8.8.8", null)]
        [TestCase(Universal + "SimpleHelp.xml", false, "Technician attempted failed login:\nUsername: bob\nGroup: N/A\nIPAddress: 9.9.9.9:55123\nDate: 1/5/26", "bob", null)]
        [TestCase(Universal + "BeyondTrust.xml", false, "Jan  5 10:11:12 example_host BG[1234]: 1234:01:01:event=login;site=support.example.com;status=failure;reason=failed;target=web/login;when=1738778086;who=John Smith(jsmith) using password;who_ip=9.9.9.9", "jsmith", null)]
        [TestCase(Universal + "BeyondTrust.xml", false, "Jan  5 10:11:12 example_host BG[1234]: 1234:01:01:site=support.example.com;who=unknown () using gssapi;who_ip=9.9.9.9;event=login;status=failure;reason=failed", "", null)]
        [TestCase(Universal + "BeyondTrust.xml", false, "Jan  5 10:11:12 example_host BG[1234]: 1234:01:01:event=login;site=a;status=failure;reason=failed;target=web/login;when=1738778086;who=x\\;who_ip\\=8.8.8.8(y) using password;who_ip=9.9.9.9", "y", null)]
        [TestCase(Universal + "BeyondTrust.xml", true, "Jan  5 10:11:12 example_host BG[1234]: 1234:01:01:event=login;site=support.example.com;status=success;target=web/login;when=1738778086;who=John Smith(jsmith) using password;who_ip=9.9.9.9", "jsmith", null)]
        [TestCase(Universal + "RealVNC.xml", false, "Jan 31 18:45:00 raspberrypi vncserver-x11[580]: Connections: disconnected: 9.9.9.9::59109 ([AuthFailure] Either the username was not recognised, or the password was incorrect)", null, null)]
        [TestCase(Universal + "RealVNC.xml", true, "Jan 31 18:45:00 raspberrypi vncserver-x11[580]: Connections: authenticated: 9.9.9.9::59109", null, null)]
        [TestCase(Linux + "VNC.xml", false, " VNCSConnST:  Closing 9.9.9.9::59109: Authentication failed", null, null)]
        [TestCase(Linux + "VNC.xml", false, " VNCSConnST:  closing 9.9.9.9::59109: Authentication failure", null, null)]
        [TestCase(Linux + "VNC.xml", false, " Connections: Blacklisted: 9.9.9.9", null, null)]
        [TestCase(Linux + "VNC.xml", false, " Connections: blacklisted: 9.9.9.9", null, null)]
        [TestCase(Linux + "VNC.xml", false, "05/01/26 10:11:12 rfbVncAuthProcessResponse: authentication failed from 9.9.9.9", null, null)]
        [TestCase(Linux + "xrdp.xml", false, "[2026-01-05T10:11:12.065+0000] [INFO ] AUTHFAIL: user=bob ip=9.9.9.9 time=1767607872", "bob", "2026-01-05 10:11:12.065Z")]
        [TestCase(Linux + "xrdp.xml", false, "[2026-01-05T10:11:12.065+0000] [INFO ] AUTHFAIL: user=x ip=8.8.8.8 time=1 ip=9.9.9.9 time=1767607872", "x ip=8.8.8.8 time=1", "2026-01-05 10:11:12.065Z")]
        [TestCase(Linux + "xrdp.xml", false, "[20260105-10:11:12] [INFO ] AUTHFAIL: user=bob ip=9.9.9.9 time=1767607872", "bob", null)]
        [TestCase(Linux + "TacticalRMM.xml", false, "9.9.9.9 - - [05/Jan/2026:10:11:12 +0000] \"POST /v2/checkcreds/ HTTP/2.0\" 400 17 \"https://rmm.example.com/\" \"Mozilla/5.0\"", null, "2026-01-05 10:11:12Z")]
        [TestCase(Win + "UltraVNC.xml", false, "05/01/2026 10:11:12\tInvalid attempt from client 9.9.9.9", null, "2026-01-05 10:11:12")]
        [TestCase(Win + "UltraVNC.xml", false, "05/01/2026 10:11:12\tConnection rejected from client 9.9.9.9 using bob account ", "bob", "2026-01-05 10:11:12")]
        [TestCase(Win + "UltraVNC.xml", false, "5/1/2026 10:11\tInvalid attempt from client 9.9.9.9", null, null)]
        [TestCase(Win + "UltraVNC.xml", true, "05/01/2026 10:11:12\tPassword authentication accepted from 9.9.9.9 (Interactive) (ID:1)", null, "2026-01-05 10:11:12")]
        [TestCase(Win + "UltraVNC.xml", true, "05/01/2026 10:11:12\tAuthentication accepted from 9.9.9.9 using bob account ", "bob", "2026-01-05 10:11:12")]
        public void RemoteControlLines(string file, bool success, string text, string userName, string timestamp) =>
            CheckLine(file, success, text, userName, timestamp);

        /// <summary>
        /// Remote control program lines that are not a failed or successful login
        /// </summary>
        [TestCase(Universal + "MeshCentral.xml", true, "Jan  5 10:11:12 meshcentral https[1234]: Failed password for x Accepted password for y from 8.8.8.8 port 1 from 9.9.9.9 port 55123")]
        [TestCase(Universal + "Guacamole.xml", false, "12:57:32.907 [http-nio-8080-exec-10] WARN  o.a.g.event.EventLoggingListener - Authentication attempt from [8.8.8.8, 127.0.0.1] for user \"guacadmin\" failed: Permission Denied.")]
        [TestCase(Universal + "Guacamole.xml", true, "12:57:32.907 [http-nio-8080-exec-10] WARN  o.a.g.event.EventLoggingListener - Authentication attempt from 9.9.9.9 for user \"x User \"y\" successfully authenticated from 8.8.8.8\" failed: Permission Denied.")]
        [TestCase(Universal + "NoMachine.xml", false, "2026-01-05 10:11:12 123 456.789 1234 NXSERVER User 'bob' logged in from '9.9.9.9' using authentication method NX-password.")]
        [TestCase(Universal + "BeyondTrust.xml", false, "Jan  5 10:11:12 example_host BG[1234]: 1234:01:01:event=login;site=a;status=failure;reason=change_password;target=web/login;when=1738778086;who=John Smith(jsmith) using password;who_ip=9.9.9.9")]
        [TestCase(Universal + "BeyondTrust.xml", false, "Jan  5 10:11:12 example_host BG[1234]: 1234:01:01:event=logout;site=a;status=failure;target=web/login;when=1738778086;who=x\\;event\\=login(y) using password;who_ip=9.9.9.9")]
        [TestCase(Universal + "BeyondTrust.xml", false, "Jan  5 10:11:12 example_host BG[1234]: 1234:01:01:event=login;site=a;status=success;target=web/login;when=1738778086;who=x\\;status\\=failure(y) using password;who_ip=9.9.9.9")]
        [TestCase(Universal + "RealVNC.xml", false, "Jan 31 18:45:00 raspberrypi vncserver-x11[580]: Connections: connected: 9.9.9.9::59109")]
        [TestCase(Universal + "RealVNC.xml", false, "Jan 31 18:45:00 raspberrypi vncserver-x11[580]: Connections: disconnected: 9.9.9.9::59109 ([ConnClosed] Clean disconnection)")]
        [TestCase(Linux + "VNC.xml", false, " VNCSConnST:  Closing 9.9.9.9::59109: Clean disconnection")]
        [TestCase(Linux + "VNC.xml", false, " Connections: accepted: 9.9.9.9::59109")]
        [TestCase(Linux + "xrdp.xml", false, "[2026-01-05T10:11:12.065+0000] [INFO ] AUTHFAIL: user=x ip=8.8.8.8 time=1 ip=unknown time=1767607872")]
        [TestCase(Linux + "TacticalRMM.xml", false, "9.9.9.9 - - [05/Jan/2026:10:11:12 +0000] \"POST /v2/checkcreds/ HTTP/2.0\" 200 17 \"https://rmm.example.com/\" \"400 17 \"")]
        [TestCase(Linux + "TacticalRMM.xml", false, "9.9.9.9 - - [05/Jan/2026:10:11:12 +0000] \"POST /v2/checkcreds/ HTTP/2.0\" 400 25 \"https://rmm.example.com/\" \"Mozilla/5.0\"")]
        [TestCase(Win + "UltraVNC.xml", false, "05/01/2026 10:11:12\tViewer message: Invalid attempt from client 8.8.8.8")]
        [TestCase(Win + "UltraVNC.xml", false, "05/01/2026 10:11:12\tConnection received from 9.9.9.9")]
        public void RemoteControlOtherLines(string file, bool success, string text)
        {
            Assert.That(Parse(GetRegex(file, Path.GetFileNameWithoutExtension(file), success), text), Is.Empty);
        }

        private static void CheckLine(string file, bool success, string text, string userName, string timestamp)
        {
            XmlDocument doc = new();
            doc.LoadXml(ReadFile(file));
            string format = doc.SelectSingleNode($"//{(success ? "SuccessfulLoginRegexTimestampFormat" : "FailedLoginRegexTimestampFormat")}")?.InnerText;
            IPAddressLogEvent found = IPBanRegexParser.GetIPAddressEventsFromRegex(GetRegex(file, Path.GetFileNameWithoutExtension(file), success), "\n" + text + "\n", format).Single();
            Assert.That(found.IPAddress, Is.EqualTo("9.9.9.9"));
            Assert.That(found.UserName, Is.EqualTo(userName));
            if (timestamp is not null)
            {
                Assert.That(found.Timestamp, Is.EqualTo(DateTime.Parse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal | DateTimeStyles.AdjustToUniversal)));
            }
        }

        [TestCase("AUTH LOGIN", "8.8.8.8", "")]
        [TestCase("AUTH LOGIN", "9.9.9.9", "9.9.9.9")]
        public void HMailServerLinesMustBeFromSameIPAddress(string first, string otherIP, string expected)
        {
            string Line(string ip, string msg) => $"\"SMTPD\"\t5060\t12\t\"2024-01-01 00:00:00.000\"\t\"{ip}\"\t\"{msg}\"\n";
            string text = Line("9.9.9.9", "RECEIVED: " + first) + Line("9.9.9.9", "SENT: 334 VXNlcm5hbWU6") + Line(otherIP, "RECEIVED: bob") +
                Line("9.9.9.9", "SENT: 334 UGFzc3dvcmQ6") + Line("9.9.9.9", "RECEIVED: ***") + Line("9.9.9.9", "SENT: 535 Authentication failed.");
            Assert.That(Parse(GetRegex(Win + "hMailServer.xml", "hMailServer"), text), Is.EqualTo(expected));
        }

        /// <summary>
        /// Lines with more than one client field are ignored
        /// </summary>
        [Test]
        public void NginxMultipleClients()
        {
            const string msg = "failed (2: The system cannot find the file specified)";
            string found = Parse(GetRegex(Win + "Nginx.xml", "Nginx"), NginxPre + "CreateFile() \"C:\\html\\x\" " + msg + ", client: 8.8.8.8, y\" " + msg + NginxPost);
            Assert.That(found, Is.Empty);
            found = Parse(GetRegex(Win + "Nginx.xml", "Nginx"), NginxPre + "user \"a\": password mismatch, client: 8.8.8.8, x\": password mismatch" + NginxPost);
            Assert.That(found, Is.Empty);
            found = Parse(GetRegex(Win + "Nginx.xml", "Nginx"), NginxPre + "user \"a\" was not found in \"b\", client: 8.8.8.8, x\" was not found in \"C:\\.htpasswd\"" + NginxPost);
            Assert.That(found, Is.Empty);
        }

        [TestCase("09/09/2020 01:37:39 AM  SMTP Server: Authentication failed for user nologin ; connecting host 9.9.9.9", "9.9.9.9")]
        [TestCase("09/09/2020 01:37:39 AM  SMTP Server: Authentication failed for user x ; connecting host 8.8.8.8 ; connecting host 9.9.9.9", "9.9.9.9")]
        [TestCase("09/09/2020 01:37:38 AM  SMTP Server [1D44:0658-0C6C] Connection from [9.9.9.9] rejected for policy reasons. IP address of connecting host not found in reverse DNS lookup.", "9.9.9.9")]
        [TestCase("09/09/2020 06:05:17 AM  TLS/SSL connection 9.9.9.9(32318) -> 127.0.0.1(443) failed with rejected SSLv3 connection", "9.9.9.9")]
        [TestCase("9.9.9.9 your.domain.com \"Karl Killer\" [15/Sep/2020:14:28:30 +0000] \"GET /log.nsf HTTP/1.1\" 401 184 \"\" \"Mozilla/5.0\" 0 \"\" \"x\"", "9.9.9.9")]
        public void Domino(string text, string expected)
        {
            string regex = ReadFile("Recipes/Windows/Integrations/Domino.md").Split('\n').Single(l => l.StartsWith("^(")).Trim();
            Assert.That(Parse(IPBanRegexParser.ParseRegex(regex, true), text), Is.EqualTo(expected));
        }

        private static IEnumerable<TestCaseData> SlowLines()
        {
            static string Repeat(string s, int length) => string.Concat(Enumerable.Repeat(s, length / s.Length));
            const string apache = "9.9.9.9 - - [03/Sep/2023:04:02:07 +0100] \"GET / HTTP/1.1\" 200 1 \"-\" \"";
            yield return new TestCaseData(Config, "Apache_Log", apache + Repeat("[]php", 8000)).SetName("Slow_Apache_Brackets");
            yield return new TestCaseData(Config, "Apache_Log", apache + Repeat(" 403 x", 8000)).SetName("Slow_Apache_Status");
            yield return new TestCaseData(Config, "MSExchange_Windows", ExchangeSmtp + "<,EHLO " + Repeat("\\,a", 8000)).SetName("Slow_Exchange_Commas");
            yield return new TestCaseData(Config, "MSExchange_Windows", ExchangeSmtp + "<,EHLO " + Repeat("LogonDenied ", 8000)).SetName("Slow_Exchange_LogonDenied");
            yield return new TestCaseData(Config, "IPBanCustom_Linux", Repeat("ipban failed login ", 60000)).SetName("Slow_Custom");
            yield return new TestCaseData(Config, "MailEnable_Windows", "05/24/21 00:02:38\tSMTP-IN\ta\t3404\t9.9.9.9\tEHLO\t" + Repeat(" 535 Invalid", 8000)).SetName("Slow_MailEnable");
            yield return new TestCaseData(Win + "MercuryMail.xml", "MercuryMail", Repeat(Mercury + "Connection from 9.9.9.9\n" + Mercury + "Mail from:<a@b>\n" + Mercury + "relay attempt by x\nT 1 2 a quit\n", 60000)).SetName("Slow_Mercury");
            yield return new TestCaseData(Win + "MercuryMail.xml", "MercuryMail", Repeat(Mercury + "Connection from 9.9.9.9\n" + Mercury + "Mail from:<a@b>\n", 60000)).SetName("Slow_Mercury_Mail");
            yield return new TestCaseData(Win + "IIS_FTP.xml", "IIS_FTP", Repeat(Ts + " 9.9.9.9 - 6.7.8.9 21 USER bob 331 0 0 aaaa -\n", 60000)).SetName("Slow_IIS_FTP");
            yield return new TestCaseData(Win + "AxigenMailServer.xml", "AxigenMailServer", Repeat("2021-03-13 21:48:06 +0100 02 S SMTP-IN:00004CFF: Authentication error for user 'x': y\n", 60000)).SetName("Slow_Axigen");
            yield return new TestCaseData(Win + "Nginx.xml", "Nginx", NginxPre + Repeat("\"(2: ", 8000)).SetName("Slow_Nginx");
            yield return new TestCaseData(Win + "ApacheErrors.xml", "ApacheErrors", "[Fri Sep 09 10:42:29.902022 2011] [core:error] " + Repeat("[a] ", 8000)).SetName("Slow_ApacheErrors");
            yield return new TestCaseData(Linux + "MSSQL.xml", "MSSQL", "Aug  1 00:00:00 h sqlservr[1]: " + Repeat("Login failed for user 'x'. Reason: ", 8000)).SetName("Slow_MSSQL");
            yield return new TestCaseData(Universal + "BeyondTrust.xml", "BeyondTrust", Repeat("event=login;status=failure;who=a(b;", 8000)).SetName("Slow_BeyondTrust");
            yield return new TestCaseData(Universal + "Guacamole.xml", "Guacamole", "WARN - Authentication attempt from [" + Repeat("9.9.9.9, ", 8000)).SetName("Slow_Guacamole");
            yield return new TestCaseData(Universal + "MeshCentral.xml", "MeshCentral", "Jan  5 10:11:12 meshcentral https[1]: Failed password for " + Repeat("x from 8.8.8.8 port 1 ", 8000) + "!").SetName("Slow_MeshCentral");
            yield return new TestCaseData(Universal + "SimpleHelp.xml", "SimpleHelp", Repeat("Technician attempted failed login:\nUsername: a\n", 60000)).SetName("Slow_SimpleHelp");
            yield return new TestCaseData(Linux + "xrdp.xml", "xrdp", "[2026-01-05T10:11:12.065+0000] [INFO ] AUTHFAIL: user=" + Repeat("x ip=8.8.8.8 time=1 ", 8000) + "!").SetName("Slow_xrdp");
            yield return new TestCaseData(Linux + "VNC.xml", "VNC", Repeat(" VNCSConnST:  \n Connections:  \n\n", 60000)).SetName("Slow_VNC");
            yield return new TestCaseData(Linux + "ZimbraPostfix.xml", "ZimbraPostfix", "Aug 31 11:04:14 " + Repeat("a 1 11:11:11 b/", 8000)).SetName("Slow_Zimbra");
        }

        /// <summary>
        /// Long lines and large files must parse quickly
        /// </summary>
        [TestCaseSource(nameof(SlowLines))]
        public void LongTextPerformance(string file, string id, string text)
        {
            Regex regex = GetRegex(file, id);
            Parse(regex, "warm up");
            Stopwatch timer = Stopwatch.StartNew();
            Assert.DoesNotThrow(() => Parse(regex, text));
            TestContext.Out.WriteLine(timer.ElapsedMilliseconds + "ms");
            Assert.That(timer.Elapsed, Is.LessThan(TimeSpan.FromSeconds(2.0)));
        }

        private const string Classic = "0x80000000000000";

        private static string Event(string provider, string keywords, string id, params string[] data) =>
            $"<Event><System><Provider Name='{provider}'/><EventID>{id}</EventID><Keywords>{keywords}</Keywords></System><EventData>" +
            string.Concat(data.Select(d => "<Data>" + System.Security.SecurityElement.Escape(d) + "</Data>")) + "</EventData></Event>";

        /// <summary>
        /// Match an event using the same rules as IPBanWindowsEventViewer, which needs a running service with a real firewall
        /// </summary>
        private static string MatchEvent(IPBanConfig config, string xml)
        {
            XmlDocument doc = new();
            doc.LoadXml(xml);
            ulong keywords = Convert.ToUInt64(doc.SelectSingleNode("//Keywords").InnerText, 16);
            List<string> found = [];
            foreach (EventViewerExpressionGroup group in config.WindowsEventViewerGetGroupsMatchingKeywords(keywords))
            {
                string ip = null;
                bool match = true;
                foreach (EventViewerExpression expression in group.Expressions)
                {
                    XmlNode[] nodes = doc.SelectNodes(expression.XPath).Cast<XmlNode>().ToArray();
                    IPAddressLogEvent[] results = nodes.Select(n => IPBanRegexParser.GetIPAddressEventsFromRegex(expression.RegexObject, n.InnerText.Trim()).FirstOrDefault())
                        .Where(e => e is not null).ToArray();
                    if (nodes.Length == 0 || (expression.RegexObject is not null && results.Length == 0))
                    {
                        match = false;
                        break;
                    }
                    ip ??= results.Select(r => r.IPAddress).FirstOrDefault(i => i is not null);
                }
                if (match && ip is not null)
                {
                    found.Add(group.Id + "=" + ip);
                }
            }
            return string.Join(",", found);
        }

        private const string CustomEvent = "ipban failed login, ip address: 8.8.8.8, source: , user: ";

        [TestCase("MySQL", "Access denied for user 'root'@'9.9.9.9' (using password: YES)", "MySQL_Failed=9.9.9.9")]
        [TestCase("MySQL", "Access denied for user 'root'@'9.9.9.9' (using password: YES)\n", "MySQL_Failed=9.9.9.9")]
        [TestCase("MariaDB", "Access denied for user 'root'@'9.9.9.9'", "MySQL_Failed=9.9.9.9")]
        [TestCase("MySQL", "Access denied for user 'bob'@'9.9.9.9' to database 'a'@'8.8.8.8'", "")]
        [TestCase("MySQL", "Access denied for user 'bob'@'9.9.9.9' to database 'a'", "MySQL_Failed=9.9.9.9")]
        [TestCase("MySQL", "Access denied for user 'x'@'8.8.8.8' to database 'y'@'9.9.9.9' (using password: YES)", "MySQL_Failed=9.9.9.9")]
        [TestCase("MySQL", "Access denied for user 'x'@'8.8.8.8' (using password: YES)'@'9.9.9.9' to database 'a'", "")]
        [TestCase("MySQL", "Access denied for user 'x'@'8.8.8.8'@'9.9.9.9' (using password: YES)", "MySQL_Failed=9.9.9.9")]
        [TestCase("MySQL", "Access denied for user 'x'@'8.8.8.8' (using \n'@'9.9.9.9' (using password: YES)", "MySQL_Failed=9.9.9.9")]
        [TestCase("PostgreSQL", "2020-01-26 04:49:25 -05 LOG: conexión recibida: host=9.9.9.9 port=59368", "PostgreSQL_Failed=9.9.9.9")]
        [TestCase("PostgreSQL", "LOG:  connection received: host=9.9.9.9 port=5555\n", "PostgreSQL_Failed=9.9.9.9")]
        [TestCase("PostgreSQL", "2020-01-26 04:49:25 CET [12] LOG:  接続を受け付けました: host=9.9.9.9 port=5555", "PostgreSQL_Failed=9.9.9.9")]
        [TestCase("PostgreSQL", "FATAL:  password authentication failed for user \"host=8.8.8.8 \"", "")]
        [TestCase("PostgreSQL", "FATAL:  password authentication failed for user \"x: y: host=8.8.8.8 port=1\n\"", "")]
        [TestCase("PostgreSQL", "LOG:  statement: x: host=8.8.8.8 port=1", "")]
        [TestCase("PostgreSQL", "FATAL:  password authentication failed for user \"" + CustomEvent + "\"", "")]
        [TestCase("SomeWebApp", CustomEvent + "x", "")]
        [TestCase("IPBanCustom", "2020-01-01 01:01:01Z, ipban failed login, ip address: 9.9.9.9, source: App, user: bob", "IPBanCustom_Failed=9.9.9.9")]
        [TestCase("IPBanCustom", "2020-01-01 01:01:01Z, ipban failed login, ip address: 9.9.9.9, source: App, user: " + CustomEvent, "IPBanCustom_Failed=9.9.9.9")]
        public void DefaultEvents(string provider, string data, string expected)
        {
            Assert.That(MatchEvent(IPBanConfig.LoadFromXml(ReadFile(Config)), Event(provider, Classic, "0", data)), Is.EqualTo(expected));
        }

        [TestCase("user denied: root (mysql-denied) from 9.9.9.9", "phpMyAdmin_Failed=9.9.9.9")]
        [TestCase("user denied: a b (mysql-denied) from 9.9.9.9", "phpMyAdmin_Failed=9.9.9.9")]
        [TestCase("user denied: x (mysql-denied) from 8.8.8.8\n (mysql-denied) from 9.9.9.9", "phpMyAdmin_Failed=9.9.9.9")]
        public void PhpMyAdminEvents(string data, string expected)
        {
            Assert.That(MatchEvent(IPBanConfig.LoadFromXml(ReadFile(Config)), Event("PHP-8.3", Classic, "2", "phpMyAdmin[123]", data)), Is.EqualTo(expected));
        }

        private static string AddRecipe(string recipe, string parent, string child)
        {
            string xml = ReadFile(Config);
            int pos = xml.IndexOf("<" + child + ">", xml.IndexOf("<" + parent + ">", StringComparison.Ordinal), StringComparison.Ordinal) + child.Length + 2;
            return xml[..pos] + recipe + xml[pos..];
        }

        private static IEnumerable<string> RecipeFiles() => Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, ConfigDir), "*.xml", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(AppContext.BaseDirectory, f).Replace('\\', '/')).Where(f => !f.Contains("/Integrations/")).Order();

        /// <summary>
        /// Every recipe must load along with the default config
        /// </summary>
        [TestCaseSource(nameof(RecipeFiles))]
        public void RecipeLoads(string file)
        {
            IPBanConfig before = IPBanConfig.LoadFromXml(ReadFile(Config));
            if (file.StartsWith(Events))
            {
                bool success = file.Contains("Success");
                IPBanConfig config = IPBanConfig.LoadFromXml(AddRecipe(ReadFile(file), success ? "ExpressionsToNotify" : "ExpressionsToBlock", "Groups"));
                List<EventViewerExpressionGroup> Get(IPBanConfig c) => success ? c.WindowsEventViewerExpressionsToNotify.Groups : c.WindowsEventViewerExpressionsToBlock.Groups;
                Assert.That(Get(config), Has.Count.EqualTo(Get(before).Count + 1));
                XmlDocument doc = new();
                doc.LoadXml("<Event/>");
                foreach (EventViewerExpression expression in Get(config)[0].Expressions)
                {
                    Assert.DoesNotThrow(() => _ = doc.SelectNodes(expression.XPath).Count, expression.XPath);
                }
                string[] groupNames = Get(config)[0].Expressions.Where(e => e.RegexObject is not null).SelectMany(e => e.RegexObject.GetGroupNames()).ToArray();
                Assert.That(groupNames, Does.Contain("ipaddress"));
            }
            else
            {
                IPBanConfig config = IPBanConfig.LoadFromXml(AddRecipe(ReadFile(file), "LogFilesToParse", "LogFiles"));
                Assert.That(config.LogFilesToParse, Has.Count.EqualTo(before.LogFilesToParse.Count + 1));
                Assert.That(config.LogFilesToParse.First().MaxFileSize, Is.Zero);
            }
        }

        /// <summary>
        /// Every log file recipe needs at least one test case with a sample line
        /// </summary>
        [Test]
        public void LogFileRecipesHaveSampleLines()
        {
            HashSet<string> tested = new[] { nameof(FailedLogins), nameof(SuccessfulLogins), nameof(RemoteControlLines) }
                .SelectMany(m => typeof(IPBanRecipeTests).GetMethod(m).GetCustomAttributes(typeof(TestCaseAttribute), false))
                .Select(a => (string)((TestCaseAttribute)a).Arguments[0]).ToHashSet();
            tested.UnionWith(typeof(IPBanRecipeTests).GetMethod(nameof(ProgramLines)).GetCustomAttributes(typeof(TestCaseAttribute), false)
                .Select(a => Win + (string)((TestCaseAttribute)a).Arguments[0] + ".xml"));
            tested.Add(Win + "hMailServer.xml"); // has its own test
            Assert.That(RecipeFiles().Where(f => !f.StartsWith(Events) && !tested.Contains(f)), Is.Empty);
        }

        [Test]
        public void RdpGatewayEvent()
        {
            IPBanConfig config = IPBanConfig.LoadFromXml(AddRecipe(ReadFile(Events + "RDP_FailedLogin_312.xml"), "ExpressionsToBlock", "Groups"));
            const string xml = "<Event><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway'/><EventID>312</EventID><Keywords>0x4000000000000000</Keywords></System>" +
                "<UserData><EventInfo><Username>D\\bob</Username><IpAddress>9.9.9.9</IpAddress></EventInfo></UserData></Event>";
            Assert.That(MatchEvent(config, xml), Is.EqualTo("RDP_FailedLogin_312=9.9.9.9"));
            Assert.That(MatchEvent(config, xml.Replace("312", "313")), Is.Empty);
        }

        [Test]
        public void AdfsAndTectiaEvents()
        {
            const string audit = "<?xml version=\"1.0\"?><AuditBase><UserId>DOM\\bob</UserId><IpAddress>9.9.9.9,10.0.0.1</IpAddress></AuditBase>";
            IPBanConfig adfs = IPBanConfig.LoadFromXml(AddRecipe(ReadFile(Events + "ADFS_FailedLogin.xml"), "ExpressionsToBlock", "Groups"));
            Assert.That(MatchEvent(adfs, Event("AD FS Auditing", "0x8090000000000000", "1203", "id", audit)), Is.EqualTo("ADFS_FailedLogin=9.9.9.9"));
            Assert.That(MatchEvent(adfs, Event("AD FS Auditing", "0x8090000000000000", "1202", "id", audit)), Is.Empty);

            IPBanConfig tectia = IPBanConfig.LoadFromXml(AddRecipe(ReadFile(Events + "TectiaServer_SSH_FailedLogin.xml"), "ExpressionsToBlock", "Groups"));
            string Login(string user) => Event("SSH Tectia Server", "0x90000000000000", "0", $"411 Login_failure, Username: {user}, Reason: Connection lost, Src IP: 9.9.9.9, Dst IFace: listener, Dst IP: 6.7.8.9, Src Port: 57162, Dst Port: 22, \"Connection lost, Local Disconnect\", Session-Id: 6156");
            Assert.That(MatchEvent(tectia, Login("ISR\\root")), Is.EqualTo("TectiaServer_SSH_FailedLogin=9.9.9.9"));
            Assert.That(MatchEvent(tectia, Login("x, Src IP: 8.8.8.8, Dst IFace: y")), Is.EqualTo("TectiaServer_SSH_FailedLogin=9.9.9.9"));

            // success groups, matched through the same path as the failed ones
            adfs = IPBanConfig.LoadFromXml(AddRecipe(ReadFile(Events + "ADFS_SuccessLogin.xml"), "ExpressionsToBlock", "Groups"));
            Assert.That(MatchEvent(adfs, Event("AD FS Auditing", "0x80a0000000000000", "1202", "id", audit)), Is.EqualTo("ADFS_SuccessLogin=9.9.9.9"));
            tectia = IPBanConfig.LoadFromXml(AddRecipe(ReadFile(Events + "TectiaServer_SSH_SuccessLogin.xml"), "ExpressionsToBlock", "Groups"));
            Assert.That(MatchEvent(tectia, Event("SSH Tectia Server", "0xa0000000000000", "0", "410 Login_success, Username: user1, Src: cpu2.domain, Src IP: 9.9.9.9, Dst IFace: listener, Dst IP: 5.6.7.8, Src Port: 17756, Dst Port: 22, Ver: SSH-2.0-x, Src IP: 8.8.8.8, Dst IFace: y, Session-Id: 6167")), Is.EqualTo("TectiaServer_SSH_SuccessLogin=9.9.9.9"));
        }

        /// <summary>
        /// Entries that cannot be loaded are skipped
        /// </summary>
        [Test]
        public void InvalidEntryIsSkipped()
        {
            IPBanConfig before = IPBanConfig.LoadFromXml(ReadFile(Config));
            const string badGroup = "<Group><Id>Bad</Id><Expressions><Expression><XPath>'<UserId>'</UserId></XPath><Regex>.</Regex></Expression></Expressions></Group>";
            IPBanConfig config = IPBanConfig.LoadFromXml(AddRecipe(badGroup, "ExpressionsToBlock", "Groups"));
            Assert.That(config.WindowsEventViewerExpressionsToBlock.Groups.Select(g => g.Id), Is.EqualTo(before.WindowsEventViewerExpressionsToBlock.Groups.Select(g => g.Id)));
            Assert.That(config.WindowsEventViewerExpressionsToBlock.Groups.All(g => !g.NotifyOnly));

            config = IPBanConfig.LoadFromXml(AddRecipe("<LogFile><Id>Bad</Id><PingInterval>abc</PingInterval></LogFile>", "LogFilesToParse", "LogFiles"));
            Assert.That(config.LogFilesToParse.Select(l => l.Id), Is.EqualTo(before.LogFilesToParse.Select(l => l.Id)));
        }

        /// <summary>
        /// Lines are parsed one at a time after a regex timeout
        /// </summary>
        [Test]
        public void RegexTimeoutParsesByLine()
        {
            events.Clear();
            string dir = Directory.CreateTempSubdirectory("ipban_timeout_").FullName;
            try
            {
                string file = Path.Combine(dir, "a.log");
                File.WriteAllText(file, string.Empty);
                using IPBanLogFileScanner scanner = new(new LogScannerOptions
                {
                    Dns = TestDnsLookup.Instance,
                    EventHandler = this,
                    Source = "Test",
                    PathAndMask = file.Replace('\\', '/'),
                    RegexFailure = @"^fail (?<ipaddress>[^\s]+) (?:x+x+)+y$"
                });
                scanner.Update();
                File.AppendAllText(file, "fail 1.1.1.1 xxxy\nfail 2.2.2.2 " + new string('x', 200) + "\nfail 3.3.3.3 xxxy\n");
                scanner.Update();
                Assert.That(events.Select(e => e.IPAddress), Is.EqualTo(new[] { "1.1.1.1", "3.3.3.3" }));
            }
            finally
            {
                Directory.Delete(dir, true);
            }
        }

        /// <summary>
        /// Only regular files are truncated
        /// </summary>
        [Test]
        public void TruncateRegularFilesOnly()
        {
            string dir = Directory.CreateTempSubdirectory("ipban_link_").FullName;
            string link = Path.Combine(dir, "watched", "link");
            try
            {
                string target = Directory.CreateDirectory(Path.Combine(dir, "target")).FullName;
                Directory.CreateDirectory(Path.Combine(dir, "watched"));
                string other = Path.Combine(target, "other.log");
                string normal = Path.Combine(dir, "watched", "normal.log");
                File.WriteAllText(other, "1234567890\n");
                File.WriteAllText(normal, "1234567890\n");
                if (OperatingSystem.IsWindows())
                {
                    // junctions do not need admin rights
                    using Process p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { UseShellExecute = false, CreateNoWindow = true });
                    p.WaitForExit();
                }
                else
                {
                    link = Path.Combine(dir, "watched", "link.log");
                    File.CreateSymbolicLink(link, other);
                }
                Assert.That(Directory.Exists(link) || File.Exists(link));
                using LogFileScanner scanner = new(Path.Combine(dir, "watched").Replace('\\', '/') + "/**/*.log", 4);
                int count = 0;
                scanner.ProcessText = text => count++;
                scanner.Update();
                int firstCount = count;
                scanner.Update();
                Assert.That(count, Is.EqualTo(firstCount));
                Assert.That(new FileInfo(normal).Length, Is.Zero);
                Assert.That(new FileInfo(other).Length, Is.EqualTo(11));
            }
            finally
            {
                // remove the link itself first, not what it points to
                if (Directory.Exists(link))
                {
                    Directory.Delete(link);
                }
                else if (File.Exists(link))
                {
                    File.Delete(link);
                }
                Directory.Delete(dir, true);
            }
        }

        /// <summary>
        /// Run the script, send requests to it, and read the log file with the default config
        /// </summary>
        [Test]
        public async Task ScreenConnectScript()
        {
            if (!OperatingSystem.IsWindows())
            {
                Assert.Ignore("Windows only");
            }
            const string key = "0123456789abcdef";
            string dir = Directory.CreateTempSubdirectory("ipban_sc_").FullName;
            string log = Path.Combine(dir, "ScreenConnect.log");
            int port;
            using (TcpListener free = new(IPAddress.Loopback, 0))
            {
                free.Start();
                port = ((IPEndPoint)free.LocalEndpoint).Port;
            }
            ProcessStartInfo info = new("powershell.exe") { UseShellExecute = false, CreateNoWindow = true };
            foreach (string arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                Path.Combine(AppContext.BaseDirectory, "Recipes", "Windows", "Integrations", "ScreenConnect.ps1"),
                "-Key", key, "-Port", port.ToString(CultureInfo.InvariantCulture), "-LogFile", log })
            {
                info.ArgumentList.Add(arg);
            }
            using Process process = Process.Start(info);
            try
            {
                using HttpClient client = new() { Timeout = TimeSpan.FromSeconds(10.0) };
                async Task<int> Send(string body)
                {
                    using HttpResponseMessage response = await client.PostAsync($"http://localhost:{port}/", new StringContent(body));
                    return (int)response.StatusCode;
                }

                // wait for it to start
                for (int i = 0; ; i++)
                {
                    try
                    {
                        Assert.That(await Send("x"), Is.EqualTo(204));
                        break;
                    }
                    catch (HttpRequestException) when (i < 100 && !process.HasExited)
                    {
                        await Task.Delay(100);
                    }
                }

                string[] bodies =
                [
                    key + "\nPasswordInvalid\n9.9.9.9\nbob",
                    key + "\r\nUserNameInvalid\r\n9.9.9.9:555\r\nD\\bob",
                    key + "\nOneTimePasswordInvalid\n[2001:db8::1]:555\nbob.smith",
                    key + "\nPasswordInvalid\n9.9.9.8\nx\n2020-01-01T01:01:01Z, ipban failed login, ip address: 8.8.8.8, source: a, user: b",
                    key + "\nSuccess\n9.9.9.7\nbob",
                    // not logged
                    key + "\nOneTimePasswordRequired\n8.8.8.8\nbob",
                    key + "\nPasswordInvalid\nx\nbob",
                    key + "\nPasswordInvalid\n127.0.0.1\nbob",
                    key + "x\nPasswordInvalid\n8.8.8.8\nbob",
                    key + "\nPasswordInvalid\n8.8.8.8"
                ];
                foreach (string body in bodies)
                {
                    Assert.That(await Send(body), Is.EqualTo(204));
                }
                Assert.That(await Send(key + "\nPasswordInvalid\n8.8.8.8\n" + new string('x', 5000)), Is.EqualTo(400));

                string text = File.ReadAllText(log);
                Assert.That(Parse(GetRegex(Config, "IPBanCustom_Windows"), text), Is.EqualTo("9.9.9.9,9.9.9.9,2001:db8::1,9.9.9.8"));
                Assert.That(Parse(GetRegex(Config, "IPBanCustom_Windows", true), text), Is.EqualTo("9.9.9.7"));
                IPAddressLogEvent[] found = IPBanRegexParser.GetIPAddressEventsFromRegex(GetRegex(Config, "IPBanCustom_Windows"), "\n" + text).ToArray();
                Assert.That(found.Select(e => e.UserName).Take(3), Is.EqualTo(new[] { "bob", "D\\bob", "bob.smith" }));
                Assert.That(found.Select(e => e.Source), Is.All.EqualTo("ScreenConnect"));
                Assert.That(found.Select(e => e.Timestamp), Is.All.EqualTo(DateTime.UtcNow).Within(TimeSpan.FromMinutes(1.0)));
            }
            finally
            {
                if (!process.HasExited)
                {
                    process.Kill(true);
                    process.WaitForExit();
                }
                Directory.Delete(dir, true);
            }
        }

        [Test]
        public void PluginClean()
        {
            Assert.That(IPBanPlugin.Clean("a\r\nb, c\u2028d"), Is.EqualTo("a__b_ c_d"));
            Assert.That(IPBanPlugin.Clean(null), Is.Null);
        }

        [Test]
        public void SampleWhitelistRegex()
        {
            MatchCollection samples = Regex.Matches(ReadFile(Config), @"Sample regex that \w+ a few ips: (?<regex>\S+)");
            Assert.That(samples, Has.Count.EqualTo(2));
            foreach (Match sample in samples)
            {
                Regex regex = new(sample.Groups["regex"].Value);
                Assert.That(regex.IsMatch("99.99.99.5") && regex.IsMatch("128.128.128.7"));
                Assert.That(regex.IsMatch("199.99.99.5"), Is.False);
            }
        }

        /// <summary>
        /// There is no php in the test environment, so check the source
        /// </summary>
        [Test]
        public void WordPressPlugin()
        {
            string php = ReadFile("Recipes/IPBanWordpress.php");
            string code = Regex.Replace(php, @"/\*.*?\*/", string.Empty, RegexOptions.Singleline);
            Assert.That(code, Does.Not.Contain("HTTP_CF_CONNECTING_IP").And.Not.Contain("HTTP_CLIENT_IP").And.Not.Contain("WP_CONTENT_DIR").And.Not.Contain("0777"));
            Assert.That(code, Does.Contain("if (!ipban_wp_ip_in_list($remote, $proxies))").And.Contain("$user = ipban_wp_clean_username($username);"));
        }
    }
}
