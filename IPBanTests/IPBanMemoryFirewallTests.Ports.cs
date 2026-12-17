/*
MIT License

Copyright (c) 2012-present Digital Ruby, LLC - https://ipban.com

Block rules take allow ports and store their inverse, once. Compile implementations rely on that: they invert a
real rule's block ports back to allow ports before adding it. Merge copies rules whose ports are already stored,
so it must not invert them again or drop them.
*/

using System.Linq;
using System.Threading.Tasks;

using DigitalRuby.IPBanCore;

using NUnit.Framework;
using NUnit.Framework.Legacy;

namespace DigitalRuby.IPBanTests
{
    public partial class IPBanMemoryFirewallTests
    {
        private static string RuleName(IPBanMemoryFirewall fw, string prefix) =>
            fw.GetRuleNames().Single(n => n.Contains(prefix));

        [Test]
        public async Task BlockSingleIPs_WithAllowPorts_BlocksOnlyOtherPorts()
        {
            using var fw = new IPBanMemoryFirewall();
            await fw.BlockIPAddresses("SinglePorts", new[] { "45.45.45.45" }, new[] { new PortRange(80) });

            ClassicAssert.IsFalse(fw.IsIPAddressBlocked("45.45.45.45", port: 80));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("45.45.45.45", port: 81));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("45.45.45.45", port: 0));
        }

        [Test]
        public async Task BlockRanges_WithAllowPorts_BlocksOnlyOtherPorts()
        {
            using var fw = new IPBanMemoryFirewall();
            await fw.BlockIPAddresses("RangePorts", new[] { IPAddressRange.Parse("45.45.45.0/24") }, new[] { new PortRange(443) });

            ClassicAssert.AreEqual("0-442,444-65535", fw.GetPorts(RuleName(fw, "RangePorts")));
            ClassicAssert.IsFalse(fw.IsIPAddressBlocked("45.45.45.9", port: 443));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("45.45.45.9", port: 22));
        }

        [Test]
        public async Task BlockSingleIPs_AndBlockRanges_StoreSamePorts()
        {
            using var fw = new IPBanMemoryFirewall();
            PortRange[] allow = [new PortRange(80), new PortRange(443)];
            await fw.BlockIPAddresses("SameSingle", new[] { "45.45.45.45" }, allow);
            await fw.BlockIPAddresses("SameRange", new[] { IPAddressRange.Parse("46.46.46.0/24") }, allow);

            ClassicAssert.AreEqual(fw.GetPorts(RuleName(fw, "SameRange")), fw.GetPorts(RuleName(fw, "SameSingle")));
        }

        [Test]
        public async Task Merge_NewBlockRangeRule_KeepsPorts()
        {
            using var source = new IPBanMemoryFirewall();
            await source.BlockIPAddresses("MergeRange", new[] { IPAddressRange.Parse("45.45.45.0/24") }, new[] { new PortRange(443) });
            using var target = new IPBanMemoryFirewall();
            target.Merge(source);

            string ruleName = RuleName(target, "MergeRange");
            ClassicAssert.AreEqual(source.GetPorts(ruleName), target.GetPorts(ruleName));
            ClassicAssert.IsFalse(target.IsIPAddressBlocked("45.45.45.9", port: 443));
            ClassicAssert.IsTrue(target.IsIPAddressBlocked("45.45.45.9", port: 22));
        }

        [Test]
        public async Task Merge_NewBlockSingleIPRule_KeepsPorts()
        {
            using var source = new IPBanMemoryFirewall();
            await source.BlockIPAddresses("MergeSingle", new[] { "45.45.45.45", "2001:4860::1" }, new[] { new PortRange(80) });
            using var target = new IPBanMemoryFirewall();
            target.Merge(source);

            string ruleName = RuleName(target, "MergeSingle");
            ClassicAssert.AreEqual(source.GetPorts(ruleName), target.GetPorts(ruleName));
            ClassicAssert.IsFalse(target.IsIPAddressBlocked("45.45.45.45", port: 80));
            ClassicAssert.IsTrue(target.IsIPAddressBlocked("45.45.45.45", port: 81));
            ClassicAssert.IsTrue(target.IsIPAddressBlocked("2001:4860::1", port: 81));
        }

        [Test]
        public async Task Merge_ExistingRule_KeepsTargetPortsAndAddsAddresses()
        {
            // iptables Compile merges the ipv6 firewall into the ipv4 one; both carry the same rule and ports
            using var ipv4 = new IPBanMemoryFirewall();
            await ipv4.BlockIPAddresses("FamilyRange", new[] { IPAddressRange.Parse("45.45.45.0/24") }, new[] { new PortRange(443) });
            await ipv4.BlockIPAddresses("FamilySingle", new[] { "46.46.46.46" }, new[] { new PortRange(443) });
            using var ipv6 = new IPBanMemoryFirewall();
            await ipv6.BlockIPAddresses("FamilyRange", new[] { IPAddressRange.Parse("2001:4860::/32") }, new[] { new PortRange(443) });
            await ipv6.BlockIPAddresses("FamilySingle", new[] { "2001:4860::1" }, new[] { new PortRange(443) });
            string rangePorts = ipv4.GetPorts(RuleName(ipv4, "FamilyRange"));
            string singlePorts = ipv4.GetPorts(RuleName(ipv4, "FamilySingle"));

            ipv4.Merge(ipv6);

            ClassicAssert.AreEqual(rangePorts, ipv4.GetPorts(RuleName(ipv4, "FamilyRange")));
            ClassicAssert.AreEqual(singlePorts, ipv4.GetPorts(RuleName(ipv4, "FamilySingle")));
            ClassicAssert.IsTrue(ipv4.IsIPAddressBlocked("2001:4860:1::1", port: 22));
            ClassicAssert.IsFalse(ipv4.IsIPAddressBlocked("2001:4860:1::1", port: 443));
            ClassicAssert.IsTrue(ipv4.IsIPAddressBlocked("2001:4860::1", port: 22));
            ClassicAssert.IsFalse(ipv4.IsIPAddressBlocked("2001:4860::1", port: 443));
            ClassicAssert.IsTrue(ipv4.IsIPAddressBlocked("46.46.46.46", port: 22));
        }

        [Test]
        public async Task Merge_AllowRangeRule_KeepsPorts()
        {
            using var source = new IPBanMemoryFirewall();
            await source.AllowIPAddresses("MergeAllow", new[] { IPAddressRange.Parse("45.45.45.0/24") }, new[] { new PortRange(3389) });
            await source.AllowIPAddresses(new[] { "46.46.46.46" });
            using var target = new IPBanMemoryFirewall();
            target.Merge(source);

            ClassicAssert.IsTrue(target.IsIPAddressAllowed("45.45.45.9", 3389));
            ClassicAssert.IsFalse(target.IsIPAddressAllowed("45.45.45.9", 22));
            ClassicAssert.IsTrue(target.IsIPAddressAllowed("46.46.46.46", 22));
        }
    }
}
