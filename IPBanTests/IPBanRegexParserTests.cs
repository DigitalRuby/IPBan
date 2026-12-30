using DigitalRuby.IPBanCore;

using NUnit.Framework;
using NUnit.Framework.Legacy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace DigitalRuby.IPBanTests
{
    [TestFixture]
    public sealed partial class IPBanRegexParserTests
    {
        // ---------- Helpers ----------
        private static Match MatchSingle(string pattern, string text, bool multiline = false)
        {
            var re = IPBanRegexParser.ParseRegex(pattern, multiline);
            ClassicAssert.NotNull(re, "ParseRegex returned null");
            var m = re.Match(text);
            ClassicAssert.IsTrue(m.Success, $"Expected a match for pattern: {pattern}\nText: {text}");
            return m;
        }

        private static void AssertGroup(Match m, string groupName, string expected)
        {
            var g = m.Groups[groupName];
            ClassicAssert.IsTrue(g.Success, $"Expected group '{groupName}' to exist and succeed");
            ClassicAssert.AreEqual(expected, g.Value, $"Group {groupName} mismatch.");
        }

        // ---------- %(__prefix_line)s ----------
        [TestCase("%(__prefix_line)sERROR from <IP>", "Jan  1 00:00:01 host app[123]: ERROR from 1.2.3.4", "1.2.3.4")]
        [TestCase("%(__prefix_line)sLogin failed for <USER> from <HOST>", "Aug 10 12:01:00 x y: Login failed for jeff from 2001:db8::1", "2001:db8::1")]
        public void PrefixMacro_ExpandsAndMatches(string pattern, string text, string expectedIp)
        {
            var m = MatchSingle(pattern, text);
            AssertGroup(m, "ipaddress", expectedIp);
        }

        // ---------- <IP> ----------
        [TestCase("from <IP>", "from 9.8.7.6", "9.8.7.6")]
        [TestCase("from <IP>", "from 2001:db8::1", "2001:db8::1")]
        public void IP_Macro_MatchesIPv4AndIPv6(string pattern, string text, string expected)
        {
            var m = MatchSingle(pattern, text);
            AssertGroup(m, "ipaddress", expected);
        }

        // ---------- <HOST> (defaults: IP-only) ----------
        [TestCase("bad from <HOST>", "bad from 203.0.113.9", "203.0.113.9")]
        [TestCase("bad from <HOST>", "bad from 2001:db8:0:0::2", "2001:db8:0:0::2")]
        public void HOST_Macro_MatchesIpOnly_ByDefault(string pattern, string text, string expected)
        {
            var m = MatchSingle(pattern, text);
            AssertGroup(m, "ipaddress", expected);
        }

        // ---------- <IPV4> ----------
        [TestCase("ip=<IPV4>", "ip=10.0.0.1", true)]
        [TestCase("ip=<IPV4>", "ip=256.0.0.1", false)] // invalid octet
        public void IPV4_Macro_ValidatesOctets(string pattern, string text, bool shouldMatch)
        {
            var re = IPBanRegexParser.ParseRegex(pattern);
            ClassicAssert.NotNull(re);
            ClassicAssert.AreEqual(shouldMatch, re.IsMatch(text));
            if (shouldMatch)
            {
                var m = re.Match(text);
                AssertGroup(m, "ipaddress", "10.0.0.1");
            }
        }

        // ---------- <IPV6> ----------
        [TestCase("ip=<IPV6>", "ip=2001:0db8:85a3:0000:0000:8a2e:0370:7334")]
        [TestCase("ip=<IPV6>", "ip=2001:db8::7334")]
        [TestCase("ip=<IPV6>", "ip=fe80::1%eth0")]
        public void IPV6_Macro_CoversForms(string pattern, string text)
        {
            var m = MatchSingle(pattern, text);
            StringAssert.Contains("ip=", text);
            var pi = text.IndexOf('%');
            if (pi < 0) pi = text.Length;
            StringAssert.AreEqualIgnoringCase(text[3..pi], m.Groups["ipaddress"].Value);
        }

        // ---------- <FQDN> ----------
        [TestCase("host=<FQDN>", "host=example.com", "example.com")]
        [TestCase("host=<FQDN>", "host=a.b-c123.xn--p1ai", "a.b-c123.xn--p1ai")]
        public void FQDN_Macro_MatchesValidDomains(string pattern, string text, string expected)
        {
            var m = MatchSingle(pattern, text);
            AssertGroup(m, "fqdn", expected);
        }

        [TestCase("host=<FQDN>", "host=-bad.example.com")]
        [TestCase("host=<FQDN>", "host=bad-.example.com")]
        [TestCase("host=<FQDN>", "host=example")] // no dot
        public void FQDN_Macro_RejectsInvalidDomains(string pattern, string text)
        {
            var re = IPBanRegexParser.ParseRegex(pattern);
            ClassicAssert.NotNull(re);
            ClassicAssert.IsFalse(re.IsMatch(text));
        }

        // ---------- <USER> ----------
        [TestCase("user=<USER>", "user=alice", "alice")]
        [TestCase("user=<USER>", "user=jeff_smith-99", "jeff_smith-99")]
        [TestCase("user=<USER>", "user=\"bob\"", "bob")] // quotes excluded by pattern
        public void USER_Macro_CapturesUsername(string pattern, string text, string expected)
        {
            var m = MatchSingle(pattern, text);
            AssertGroup(m, "username", expected);
        }

        // ---------- Python named groups and backrefs ----------
        [Test]
        public void Python_NamedGroup_IsConverted()
        {
            var m = MatchSingle(@"(?P<who>[a-z]+) said hi from <IP>", "alice said hi from 1.2.3.4");
            AssertGroup(m, "who", "alice");
            AssertGroup(m, "ipaddress", "1.2.3.4");
        }

        [Test]
        public void Python_NamedBackref_IsConverted()
        {
            var m = MatchSingle(@"(?P<who>[a-z]+) (?P=who) from <IP>", "bob bob from 5.6.7.8");
            AssertGroup(m, "who", "bob");
            AssertGroup(m, "ipaddress", "5.6.7.8");
        }

        // ---------- Inline flags normalization ----------
        [TestCase(@"(?i)failed from <IP>", "FAILED from 1.2.3.4")]
        [TestCase(@"(?imx)failed  \n  from\s<IP>", "FaIlEd\nfrom 1.2.3.4")]
        [TestCase(@"(?Liu)failed\sfrom\s<IP>", "failed from 1.2.3.4")] // L/u dropped; i kept
        public void InlineFlags_KeptOrDroppedAsExpected(string pattern, string text)
        {
            var re = IPBanRegexParser.ParseRegex(pattern, multiline: true);
            ClassicAssert.NotNull(re);
            ClassicAssert.IsTrue(re.IsMatch(text));
        }

        // ---------- Multiline prefix + capture combo ----------
        [Test]
        public void Multiline_WithPrefix_AndHost()
        {
            var pattern = "%(__prefix_line)sAuth failure for <USER> from <HOST>";
            var text = string.Join("\n", new[]
            {
                "Jan 11 10:00:01 x sshd[123]: Auth failure for bob from 10.0.0.9",
                "irrelevant line",
                "Jan 11 10:00:02 x sshd[123]: Auth failure for alice from 2001:db8::1"
            });

            var re = IPBanRegexParser.ParseRegex(pattern, multiline: true);
            ClassicAssert.NotNull(re);

            var matches = re.Matches(text).Cast<Match>().ToArray();
            ClassicAssert.AreEqual(2, matches.Length);

            AssertGroup(matches[0], "username", "bob");
            AssertGroup(matches[0], "ipaddress", "10.0.0.9");

            AssertGroup(matches[1], "username", "alice");
            AssertGroup(matches[1], "ipaddress", "2001:db8::1");
        }

        // ---------- $$file(fileOrUrl) syntax ----------
        [Test]
        public void FileReplacement_LocalFile_LiteralsEscaped_AndMatched()
        {
            // create a temporary file with a variety of literal lines
            var path = System.IO.Path.GetTempFileName();
            try
            {
                var lines = new[] { "abc", "def", "g.h", "x+y*z", " [brackets] " };
                System.IO.File.WriteAllLines(path, lines);

                // anchor so the entire input must match a line from the file
                var pattern = $"^$$file({path})$";
                var re = IPBanRegexParser.ParseRegex(pattern);
                ClassicAssert.NotNull(re);

                // positives
                ClassicAssert.IsTrue(re.IsMatch("abc"));
                ClassicAssert.IsTrue(re.IsMatch("def"));
                ClassicAssert.IsTrue(re.IsMatch("g.h"));
                ClassicAssert.IsTrue(re.IsMatch("x+y*z"));
                ClassicAssert.IsTrue(re.IsMatch("[brackets]")); // trimmed in replacement

                // negatives
                ClassicAssert.IsFalse(re.IsMatch("abcd"));
                ClassicAssert.IsFalse(re.IsMatch("gxh"));
                ClassicAssert.IsFalse(re.IsMatch("there"));
            }
            finally
            {
                try { System.IO.File.Delete(path); } catch { }
            }
        }

        [Test]
        public void FileReplacement_Url_ExpandsAndMatchesKnownWords()
        {
            // external test file contains four lines: testline, testline2, hello, there
            var url = "https://api.ipban.com/test.txt";
            var pattern = $"^$$file({url})$";
            var re = IPBanRegexParser.ParseRegex(pattern);
            ClassicAssert.NotNull(re);

            // if the remote file is not reachable, make the test inconclusive instead of failing the suite
            var anyMatch = re.IsMatch("testline") || re.IsMatch("testline2") || re.IsMatch("hello") || re.IsMatch("there");
            if (!anyMatch)
            {
                Assert.Inconclusive("Remote test list not reachable or contents changed.");
            }

            // when reachable, verify all expected tokens match and some negatives do not
            if (anyMatch)
            {
                ClassicAssert.IsTrue(re.IsMatch("testline"));
                ClassicAssert.IsTrue(re.IsMatch("testline2"));
                ClassicAssert.IsTrue(re.IsMatch("hello"));
                ClassicAssert.IsTrue(re.IsMatch("there"));

                ClassicAssert.IsFalse(re.IsMatch("unknown"));
                ClassicAssert.IsFalse(re.IsMatch("hello there")); // whole string must equal one list entry
            }
        }

        // ---------- $$file:path$$ syntax (raw regex lines, not escaped) ----------
        [Test]
        public void FileReplacement_ColonSyntax_InsertsRawRegexLines()
        {
            var path = System.IO.Path.GetTempFileName();
            try
            {
                // same shape as lists/probing-wordpress.txt: one regex per line, dots already escaped
                System.IO.File.WriteAllLines(path, ["wp-login\\.php", "wp-admin"]);

                var pattern = $@"^(?<ipaddress>\S+)\s""(?:GET|POST)\s+(?<log>.*?$$file:{path.Replace('\\', '/')}$$)[^\n]*";
                var re = IPBanRegexParser.ParseRegex(pattern, multiline: true);
                ClassicAssert.NotNull(re);

                ClassicAssert.IsTrue(re.IsMatch("1.2.3.4 \"GET /wp-login.php HTTP/1.1\""));
                ClassicAssert.IsTrue(re.IsMatch("1.2.3.5 \"POST /wp-admin/ HTTP/1.1\""));
                ClassicAssert.IsTrue(re.IsMatch("1.2.3.6 \"GET /blog/wp-login.php HTTP/1.1\""));

                ClassicAssert.IsFalse(re.IsMatch("1.2.3.7 \"GET /index.html HTTP/1.1\""));
                ClassicAssert.IsFalse(re.IsMatch("1.2.3.8 \"PUT /wp-login.php HTTP/1.1\""));
                // the list entry is a regex escape, not a literal backslash
                ClassicAssert.IsFalse(re.IsMatch("1.2.3.9 \"GET /wp-login\\.php HTTP/1.1\""));

                var match = re.Match("5.6.7.8 \"GET /wp-login.php HTTP/1.1\"");
                AssertGroup(match, "ipaddress", "5.6.7.8");
                AssertGroup(match, "log", "/wp-login.php");
            }
            finally
            {
                try { System.IO.File.Delete(path); } catch { }
            }
        }

        [Test]
        public void FileReplacement_ColonSyntax_NginxCombinedLog_ParsesEvents()
        {
            var path = System.IO.Path.GetTempFileName();
            try
            {
                System.IO.File.WriteAllLines(path, ["wp-login\\.php", "wp-admin", "wp-content", "wp-includes"]);

                var pattern = @"^(?<ipaddress>[^\s]+)\s[^\s]+\s[^\s]+\s\[(?<timestamp>[^\]]+)\]\s""(?:GET|POST)\s+(?<log>.*?$$file:" +
                    path.Replace('\\', '/') + @"$$)[^\n]*";
                var re = IPBanRegexParser.ParseRegex(pattern, multiline: true);
                const string text = "\n20.219.14.152 - - [01/Oct/2026:04:54:16 +0200] \"GET /wp-content/plugins/hellopress/wp_filemanager.php HTTP/1.1\" 301 162 \"-\" \"-\"\n" +
                    "20.219.14.152 - - [01/Oct/2026:04:54:17 +0200] \"GET /wp-content/plugins/hellopress/wp_filemanager.php HTTP/1.1\" 404 638 \"-\" \"-\"\n";

                var events = IPBanRegexParser.GetIPAddressEventsFromRegex(re, text, "dd/MMM/yyyy:HH:mm:ss zzz").ToArray();
                ClassicAssert.AreEqual(2, events.Length);
                foreach (var info in events)
                {
                    ClassicAssert.AreEqual("20.219.14.152", info.IPAddress);
                    ClassicAssert.AreEqual("/wp-content", info.LogData);
                }
                ClassicAssert.AreEqual(new System.DateTime(2026, 10, 1, 2, 54, 16, System.DateTimeKind.Utc), events[0].Timestamp);
            }
            finally
            {
                try { System.IO.File.Delete(path); } catch { }
            }
        }

        // ---------- SSH expressions of the default config ----------
        private const string SshAddress = "11.11.12.13";
        private const string Rfc3164 = "Dec 30 08:15:29 host sshd[5774]: ";
        private const string Rfc3164Session = "Dec 30 08:15:29 host sshd-session[5774]: ";
        private const string Iso8601 = "2026-12-30T08:15:29.123456+00:00 host sshd-session[5774]: ";

        private static readonly string[] sshHeaders = [Rfc3164, Rfc3164Session, Iso8601];

        private static readonly Lazy<IPBanConfig> defaultConfig = new(() =>
            IPBanConfig.LoadFromXml(System.IO.File.ReadAllText(System.IO.Path.Combine(AppContext.BaseDirectory, "ipban.config"))));

        private static IPAddressLogEvent[] ParseSshLog(string text, bool success = false)
        {
            var file = defaultConfig.Value.LogFilesToParse.Single(f => f.Id == "SSH_Linux");
            string regex = success ? file.SuccessfulLoginRegex : file.FailedLoginRegex;

            return IPBanRegexParser.GetIPAddressEventsFromRegex(IPBanRegexParser.ParseRegex(regex, true),
                "\n" + text + "\n").ToArray();
        }

        private static IPAddressLogEvent[] ParseSshEventViewer(string id, string text)
        {
            var groups = defaultConfig.Value.WindowsEventViewerExpressionsToBlock.Groups
                .Concat(defaultConfig.Value.WindowsEventViewerExpressionsToNotify.Groups);
            var expression = groups.Single(g => g.Id == id).Expressions.Last();
            return IPBanRegexParser.GetIPAddressEventsFromRegex(expression.RegexObject, text).ToArray();
        }

        private static readonly string[] sshUserNames =
        [
            "x from 5.6.7.8 port 1 ssh2",
            "x 5.6.7.8 port 1 [preauth]",
            "x from 5.6.7.8",
            "Did not receive identification string from 5.6.7.8",
            "Failed password for root from 5.6.7.8 port 1 ssh2",
            "Failed password for invalid user root from 5.6.7.8 port 1 ssh2",
            "Connection closed by 5.6.7.8 port 1 [preauth]",
            "Disconnected from 5.6.7.8 port 1 [preauth]",
            "Disconnected from authenticating user root 5.6.7.8 port 1 [preauth]",
            "invalid user x from 5.6.7.8 port 1",
            "sshd[1]: Failed password for root from 5.6.7.8 port 1 ssh2",
            "sshd[1]: Did not receive identification string from 5.6.7.8",
            "Dec 30 08:15:29 host sshd[1]: Invalid user x from 5.6.7.8 port 1",
            "message repeated 2 times: [ Failed password for root from 5.6.7.8 port 1 ssh2]",
            "message repeated 99999999999999999999 times",
            "message repeated 2147483647 times",
            "message repeated 0 times",
            "x Accepted password for root from 5.6.7.8 port 1 ssh2",
            "x Accepted password for root from 11.11.12.13 port 1 ssh2",
            "sshd[1]: Accepted publickey for root from 11.11.12.13 port 1 ssh2"
        ];

        private static readonly string[] sshUserNameMessages =
        [
            "Invalid user {0} from 11.11.12.13 port 39866",
            "Failed password for invalid user {0} from 11.11.12.13 port 39866 ssh2",
            "Failed none for invalid user {0} from 11.11.12.13 port 39866 ssh2",
            "Failed keyboard-interactive/pam for invalid user {0} from 11.11.12.13 port 39866 ssh2",
            "Failed publickey for invalid user {0} from 11.11.12.13 port 39866 ssh2: RSA SHA256:abc",
            "Postponed keyboard-interactive for invalid user {0} from 11.11.12.13 port 39866 ssh2 [preauth]",
            "error: maximum authentication attempts exceeded for invalid user {0} from 11.11.12.13 port 39866 ssh2 [preauth]",
            "error: PAM: User not known to the underlying authentication module for illegal user {0} from 11.11.12.13",
            "Connection closed by invalid user {0} 11.11.12.13 port 39866 [preauth]",
            "Connection reset by invalid user {0} 11.11.12.13 port 39866 [preauth]",
            "Disconnected from invalid user {0} 11.11.12.13 port 39866 [preauth]",
            "Disconnecting invalid user {0} 11.11.12.13 port 39866: Too many authentication failures [preauth]",
            "input_userauth_request: invalid user {0} [preauth]"
        ];

        private static readonly string[] sshOtherMessages =
        [
            "Bad protocol version identification '{0}' from 11.11.12.13 port 39866",
            "Received disconnect from 11.11.12.13 port 39866:11: {0} [preauth]",
            "Unable to negotiate with 11.11.12.13 port 39866: no matching key exchange method found. Their offer: {0} [preauth]",
            "Failed publickey for invalid user x from 11.11.12.13 port 39866 ssh2: RSA-CERT SHA256:abc ID {0} (serial 0) CA RSA SHA256:def",
            "Failed hostbased for invalid user x from 11.11.12.13 port 39866 ssh2: RSA SHA256:abc, client user \"{0}\", client host \"h\""
        ];

        private static readonly string[] sshFailedMessages =
        [
            "Failed password for invalid user {0} from 11.11.12.13 port 39866 ssh2",
            "Connection closed by invalid user {0} 11.11.12.13 port 39866 [preauth]",
            "Connection reset by invalid user {0} 11.11.12.13 port 39866 [preauth]",
            "Disconnected from invalid user {0} 11.11.12.13 port 39866 [preauth]"
        ];

        private static string[] SshMessages() => sshUserNameMessages.Concat(sshOtherMessages)
            .SelectMany(m => sshUserNames.Select(u => string.Format(m, u))).ToArray();

        [TestCaseSource(nameof(SshMessages))]
        public void Ssh_LogFile_Messages(string message)
        {
            foreach (string header in sshHeaders)
            {
                foreach (var evt in ParseSshLog(header + message).Concat(ParseSshLog(header + message, true)))
                {
                    ClassicAssert.AreEqual(SshAddress, evt.IPAddress, header + message);
                    ClassicAssert.AreEqual(IPAddressEventType.FailedLogin, evt.Type);
                }
                ClassicAssert.IsEmpty(ParseSshLog(header + message, true));
            }
        }

        [TestCaseSource(nameof(SshMessages))]
        public void Ssh_EventViewer_Messages(string message)
        {
            foreach (var evt in ParseSshEventViewer("SSH_OpenSSH_Failed", message))
            {
                ClassicAssert.AreEqual(SshAddress, evt.IPAddress);
            }
            ClassicAssert.IsEmpty(ParseSshEventViewer("SSH_OpenSSH_Success", message));
        }

        [Test]
        public void Ssh_UserNames_FailedLogin([ValueSource(nameof(sshUserNames))] string userName,
            [ValueSource(nameof(sshFailedMessages))] string message)
        {
            message = string.Format(message, userName);
            foreach (var events in sshHeaders.Select(h => ParseSshLog(h + message)).Append(ParseSshEventViewer("SSH_OpenSSH_Failed", message)))
            {
                ClassicAssert.AreEqual(1, events.Length);
                ClassicAssert.AreEqual(SshAddress, events[0].IPAddress);
                ClassicAssert.AreEqual(1, events[0].Count);
            }
        }

        [TestCaseSource(nameof(sshUserNames))]
        public void Ssh_UserNames_EventViewerApplicationLog(string userName)
        {
            var events = ParseSshEventViewer("SSH_Application_Failed", $"sshd: PID 50650: Invalid user {userName} from {SshAddress} port 42786");
            ClassicAssert.AreEqual(1, events.Length);
            ClassicAssert.AreEqual(SshAddress, events[0].IPAddress);
        }

        [Test]
        public void Ssh_MultipleLines()
        {
            var events = ParseSshLog(string.Join('\n',
                Iso8601 + "Failed password for root from 1.1.1.1 port 1 ssh2",
                Iso8601 + $"Failed password for invalid user message repeated 99999999999999999999 times from {SshAddress} port 2 ssh2",
                Rfc3164 + $"Invalid user x from 5.6.7.8 port 1 ssh2 from {SshAddress} port 3",
                Rfc3164 + "Failed password for root from 2.2.2.2 port 4 ssh2"));
            CollectionAssert.AreEqual(new[] { "1.1.1.1", SshAddress, SshAddress, "2.2.2.2" }, events.Select(e => e.IPAddress));
            CollectionAssert.AreEqual(new[] { 1, 1, 1, 1 }, events.Select(e => e.Count));
        }

        [TestCase("Failed password for root from 1.2.3.4 port 29160 ssh2", "root", "1.2.3.4")]
        [TestCase("Failed password for invalid user bob from 2001:db8::1 port 29160 ssh2", "bob", "2001:db8::1")]
        [TestCase("Did not receive identification string from 1.2.3.4 port 29160", null, "1.2.3.4")]
        [TestCase("Connection closed by 1.2.3.4 port 56032 [preauth]", null, "1.2.3.4")]
        [TestCase("Connection closed by authenticating user root 1.2.3.4 port 56032 [preauth]", "root", "1.2.3.4")]
        [TestCase("Connection reset by invalid user bob 1.2.3.4 port 56032 [preauth]", "bob", "1.2.3.4")]
        [TestCase("Disconnected from 1.2.3.4 port 56032 [preauth]", null, "1.2.3.4")]
        [TestCase("Disconnected from authenticating user root 1.2.3.4 port 56032 [preauth]", "root", "1.2.3.4")]
        [TestCase("Disconnected from invalid user bob 1.2.3.4 port 56032 [preauth]", "bob", "1.2.3.4")]
        [TestCase("Failed password for invalid user two words from 1.2.3.4 port 29160 ssh2", "two words", "1.2.3.4")]
        public void Ssh_FailedLogins(string message, string userName, string ipAddress)
        {
            foreach (var events in sshHeaders.Select(h => ParseSshLog(h + message)).Append(ParseSshEventViewer("SSH_OpenSSH_Failed", message)))
            {
                ClassicAssert.AreEqual(1, events.Length);
                ClassicAssert.AreEqual(ipAddress, events[0].IPAddress);
                ClassicAssert.AreEqual(userName, events[0].UserName);
                ClassicAssert.AreEqual(1, events[0].Count);
            }
        }

        [TestCase("Failed password for root from 1.2.3.4 port 29160 ssh2", "root")]
        [TestCase("Failed password for invalid user bob from 1.2.3.4 port 29160 ssh2", "bob")]
        public void Ssh_RepeatedMessage(string message, string userName)
        {
            foreach (string header in sshHeaders)
            {
                var evt = ParseSshLog(header + "message repeated 3 times: [ " + message + "]").Single();
                ClassicAssert.AreEqual("1.2.3.4", evt.IPAddress);
                ClassicAssert.AreEqual(userName, evt.UserName);
                ClassicAssert.AreEqual(3, evt.Count);
            }
        }

        [TestCase("Invalid user bob from 1.2.3.4 port 29160")]
        [TestCase("Illegal user bob from 1.2.3.4")]
        [TestCase("Failed password for invalid user bob from 1.2.3.4 port 29160 ssh2")]
        [TestCase("Failed keyboard-interactive/pam for invalid user bob from 1.2.3.4 port 29160 ssh2")]
        [TestCase("error: PAM: User not known to the underlying authentication module for illegal user bob from 1.2.3.4")]
        [TestCase("error: maximum authentication attempts exceeded for invalid user bob from 1.2.3.4 port 29160 ssh2 [preauth]")]
        public void Ssh_InvalidUserLines(string message)
        {
            foreach (string header in new[] { Rfc3164, Rfc3164Session })
            {
                var evt = ParseSshLog(header + message).Single();
                ClassicAssert.AreEqual("1.2.3.4", evt.IPAddress);
                ClassicAssert.AreEqual("bob", evt.UserName);
            }
        }

        [TestCase("Accepted password for root from 1.2.3.4 port 29160 ssh2")]
        [TestCase("Accepted publickey for root from 1.2.3.4 port 29160 ssh2: RSA-CERT SHA256:abc ID x from 5.6.7.8 port 1 ssh2 (serial 0) CA RSA SHA256:def")]
        public void Ssh_SuccessfulLogins(string message)
        {
            foreach (var events in sshHeaders.Select(h => ParseSshLog(h + message, true)).Append(ParseSshEventViewer("SSH_OpenSSH_Success", message)))
            {
                ClassicAssert.AreEqual(1, events.Length);
                ClassicAssert.AreEqual("1.2.3.4", events[0].IPAddress);
                ClassicAssert.AreEqual("root", events[0].UserName);
            }
        }
    }
}
