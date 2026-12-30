/*
MIT License

Copyright (c) 2012-present Digital Ruby, LLC - https://ipban.com

Range rules binary search with a comparer that treats overlapping ranges as equal, which only finds every
address when no two ranges in a rule overlap. These tests cover overlapping, nested and unsorted ranges
on create and on merge (Add).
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
        [Test]
        public async Task RangeRule_RangeContainingOtherRanges_MatchesEveryAddress()
        {
            using var fw = new IPBanMemoryFirewall();
            await fw.BlockIPAddresses("Overlap", new[]
            {
                IPAddressRange.Parse("45.45.0.0-45.45.255.255"),
                IPAddressRange.Parse("45.45.1.0/24"),
                IPAddressRange.Parse("45.45.2.0/24"),
                IPAddressRange.Parse("45.45.3.0/24"),
                IPAddressRange.Parse("45.45.4.0/24")
            });

            // past the nested ranges, a search over unmerged ranges walks right and misses the containing range
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("45.45.200.1"));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("45.45.0.1"));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("45.45.3.3"));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("45.45.255.255"));
            ClassicAssert.IsFalse(fw.IsIPAddressBlocked("45.46.0.0"));
            ClassicAssert.IsFalse(fw.IsIPAddressBlocked("45.44.255.255"));
            CollectionAssert.AreEqual(new[] { "45.45.0.0/16" },
                fw.EnumerateIPAddresses("Overlap").Select(r => r.ToCidrString()).ToArray());
        }

        [Test]
        public async Task RangeRule_UnsortedPartialOverlaps_AreMergedAndGapsKept()
        {
            using var fw = new IPBanMemoryFirewall();
            await fw.BlockIPAddresses("Partial", new[]
            {
                IPAddressRange.Parse("46.0.0.50-46.0.1.0"),
                IPAddressRange.Parse("47.0.0.0/24"),
                IPAddressRange.Parse("46.0.0.0-46.0.0.100"),
                IPAddressRange.Parse("46.0.0.60-46.0.0.70"),
                IPAddressRange.Parse("46.0.0.0-46.0.0.10")
            });

            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("46.0.0.0"));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("46.0.0.65"));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("46.0.0.101"));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("46.0.1.0"));
            ClassicAssert.IsFalse(fw.IsIPAddressBlocked("46.0.1.1"));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("47.0.0.200"));
            ClassicAssert.AreEqual(2, fw.EnumerateIPAddresses("Partial").Count());
        }

        [Test]
        public async Task RangeRule_Ipv6Overlaps_AreMerged()
        {
            using var fw = new IPBanMemoryFirewall();
            await fw.BlockIPAddresses("V6", new[]
            {
                IPAddressRange.Parse("2001:4860::/32"),
                IPAddressRange.Parse("2001:4860:1::/48"),
                IPAddressRange.Parse("2001:4860:2::/48"),
                IPAddressRange.Parse("2001:4860:3::/48")
            });

            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("2001:4860:ffff::1"));
            ClassicAssert.IsTrue(fw.IsIPAddressBlocked("2001:4860:2::1"));
            ClassicAssert.IsFalse(fw.IsIPAddressBlocked("2001:4861::1"));
            ClassicAssert.AreEqual(1, fw.EnumerateIPAddresses("V6").Count());
        }

        [Test]
        public async Task AllowRangeRule_Overlaps_StillWinOverBlock()
        {
            using var fw = new IPBanMemoryFirewall();
            await fw.BlockIPAddresses("Block", new[] { IPAddressRange.Parse("48.0.0.0/16") });
            await fw.AllowIPAddresses("Allow", new[]
            {
                IPAddressRange.Parse("48.0.0.0-48.0.255.255"),
                IPAddressRange.Parse("48.0.1.0/24"),
                IPAddressRange.Parse("48.0.2.0/24")
            });

            ClassicAssert.IsFalse(fw.IsIPAddressBlocked("48.0.200.1"));
            ClassicAssert.IsTrue(fw.IsIPAddressAllowed("48.0.200.1"));
        }

        [Test]
        public async Task Merge_OverlappingRangeExtendingExisting_IsNotDropped()
        {
            // Add used to skip any incoming range that overlapped an existing one, losing the part past the existing end
            using var target = new IPBanMemoryFirewall();
            using var source = new IPBanMemoryFirewall();
            await target.BlockIPAddresses("Merge", new[] { IPAddressRange.Parse("49.0.0.0/24") });
            await source.BlockIPAddresses("Merge", new[]
            {
                IPAddressRange.Parse("49.0.0.128-49.0.1.255"),
                IPAddressRange.Parse("49.0.5.0/24")
            });

            target.Merge(source);

            ClassicAssert.IsTrue(target.IsIPAddressBlocked("49.0.0.1"));
            ClassicAssert.IsTrue(target.IsIPAddressBlocked("49.0.1.100"));
            ClassicAssert.IsTrue(target.IsIPAddressBlocked("49.0.5.5"));
            ClassicAssert.IsFalse(target.IsIPAddressBlocked("49.0.2.0"));
            ClassicAssert.AreEqual(2, target.EnumerateIPAddresses("Merge").Count());
        }
    }
}
