/*
MIT License

Copyright (c) 2012-present Digital Ruby, LLC - https://ipban.com

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

using DigitalRuby.IPBanCore;

using NUnit.Framework;
using NUnit.Framework.Legacy;

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Xml;

namespace DigitalRuby.IPBanTests
{
    /// <summary>
    /// Tests for adding and removing log file scanners when the config changes
    /// </summary>
    [TestFixture]
    public class IPBanLogManagerTests
    {
        private const string noPlatformRegex = "^NoSuchPlatform$";

        private IPBanService service;
        private string logFile;

        [SetUp]
        public void Setup()
        {
            logFile = Path.Combine(Path.GetTempPath(), "ipban_log_manager_test_" + Guid.NewGuid().ToString("N") + ".log").Replace('\\', '/');
            File.WriteAllText(logFile, string.Empty);
        }

        [TearDown]
        public void Teardown()
        {
            IPBanService.DisposeIPBanTestService(service);
            service = null;
            ExtensionMethods.FileDeleteWithRetry(logFile);
        }

        [Test]
        public async Task TestLogFileScannerRemovedWhenPlatformNoLongerMatches()
        {
            service = IPBanService.CreateAndStartIPBanTestService<IPBanService>(configFileModifier: config =>
            {
                XmlDocument doc = new();
                doc.LoadXml(config);
                AddLogFile(doc, ".");
                return doc.OuterXml;
            });

            ClassicAssert.AreEqual(1, CountScanners(), "scanner should exist when the platform matches");

            // disable the entry by changing its platform regex, the running scanner must be removed
            await WritePlatformRegex(noPlatformRegex);
            ClassicAssert.AreEqual(0, CountScanners(), "scanner should be removed when the platform no longer matches");

            // enable the entry again, a new scanner must be added
            await WritePlatformRegex(".");
            ClassicAssert.AreEqual(1, CountScanners(), "scanner should be added again when the platform matches");
        }

        [Test]
        public async Task TestLogFileScannerKeptWhenAnotherEntryForSamePathMatchesPlatform()
        {
            service = IPBanService.CreateAndStartIPBanTestService<IPBanService>(configFileModifier: config =>
            {
                XmlDocument doc = new();
                doc.LoadXml(config);
                AddLogFile(doc, ".");
                return doc.OuterXml;
            });

            ClassicAssert.AreEqual(1, CountScanners());

            // add a second entry for the same path that does not match this platform, the scanner from the first entry must stay
            XmlDocument doc = new();
            doc.LoadXml(service.Config.Xml);
            AddLogFile(doc, noPlatformRegex);
            await service.WriteConfigAsync(doc.OuterXml);
            await service.RunCycleAsync();

            ClassicAssert.AreEqual(1, CountScanners(), "scanner should stay while another entry for the same path matches the platform");
        }

        private int CountScanners()
        {
            ClassicAssert.IsTrue(service.TryGetUpdater<IPBanLogManager>(out var logManager));
            return logManager.LogFilesToParse.Count(s => s.PathAndMask == logFile);
        }

        private async Task WritePlatformRegex(string platformRegex)
        {
            XmlDocument doc = new();
            doc.LoadXml(service.Config.Xml);
            var platformNodes = doc.SelectNodes("//LogFile[PathAndMask='" + logFile + "']/PlatformRegex");
            ClassicAssert.AreEqual(1, platformNodes.Count);
            platformNodes[0].InnerText = platformRegex;
            await service.WriteConfigAsync(doc.OuterXml);
            await service.RunCycleAsync();
        }

        private void AddLogFile(XmlDocument doc, string platformRegex)
        {
            var logFiles = doc.SelectSingleNode("//LogFiles");
            var logFileNode = doc.CreateElement("LogFile");
            void Add(string name, string value)
            {
                var node = doc.CreateElement(name);
                node.InnerText = value;
                logFileNode.AppendChild(node);
            }
            Add("Source", "LogManagerTest");
            Add("PathAndMask", logFile);
            Add("FailedLoginRegex", @"failed login from (?<ipaddress>[0-9\.]+)");
            Add("PlatformRegex", platformRegex);
            Add("PingInterval", "10000");
            Add("MaxFileSize", "0");
            Add("FailedLoginThreshold", "0");
            logFiles.AppendChild(logFileNode);
        }
    }
}
