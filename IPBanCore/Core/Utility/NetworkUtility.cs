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

using Microsoft.Win32;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace DigitalRuby.IPBanCore
{
    /// <summary>
    /// Network utility methods
    /// </summary>
    public static class NetworkUtility
    {
        // https://en.wikipedia.org/wiki/Reserved_IP_addresses

        /// <summary>
        /// First ipv4
        /// </summary>
        public static readonly System.Net.IPAddress FirstIPV4 = System.Net.IPAddress.Parse("0.0.0.0");

        /// <summary>
        /// Last ipv4
        /// </summary>
        public static readonly System.Net.IPAddress LastIPV4 = System.Net.IPAddress.Parse("255.255.255.255");

        /// <summary>
        /// IPV4 internal ranges
        /// </summary>
        public static readonly IReadOnlyCollection<IPAddressRange> InternalRangesIPV4 =
        [
            IPAddressRange.Parse("0.0.0.0-0.255.255.255"), // current local/this network
            IPAddressRange.Parse("10.0.0.0-10.255.255.255"), // local comms within private network
            IPAddressRange.Parse("100.64.0.0-100.127.255.255"), // shared address space
            IPAddressRange.Parse("127.0.0.0–127.255.255.255"), // loopback
            IPAddressRange.Parse("169.254.0.0-169.254.255.255"), // link-local
            IPAddressRange.Parse("172.16.0.0-172.31.255.255"), // local comms within private network
            IPAddressRange.Parse("192.0.0.0-192.0.0.255"), // ds-lite
            IPAddressRange.Parse("192.0.2.0-192.0.2.255"), // test-net-1
            IPAddressRange.Parse("192.88.99.0-192.88.99.255 "), // reserved
            IPAddressRange.Parse("192.168.0.0-192.168.255.255"), // local comms within private network
            IPAddressRange.Parse("198.18.0.0-198.19.255.255"), // benchmark internetwork subnet
            IPAddressRange.Parse("198.51.100.0-198.51.100.255"), // test-net-2
            IPAddressRange.Parse("203.0.113.0-203.0.113.255"), // test-net-3
            IPAddressRange.Parse("224.0.0.0-255.255.255.255"), // test-net-3
            //IPAddressRange.Parse("224.0.0.0-239.255.255.255"), // multicast D
            //IPAddressRange.Parse("240.0.0.0-255.255.255.255") // subnet
        ];
        private static readonly List<IPV4Range> internalRangesIPV4Optimized = InternalRangesIPV4.Select(r => new IPV4Range(r)).ToList();

        /// <summary>
        /// Public ranges ipv4
        /// </summary>
        public static readonly IReadOnlyCollection<IPAddressRange> PublicRangesIPV4 = // InternalRangesIPV4.Invert(false).ToList();
        [
            IPAddressRange.Parse("1.0.0.0-9.255.255.255"),
            IPAddressRange.Parse("11.0.0.0-100.63.255.255"),
            IPAddressRange.Parse("100.128.0.0-169.253.255.255"), // includes 127.* localhost addresses
            IPAddressRange.Parse("169.255.0.0-172.15.255.255"),
            IPAddressRange.Parse("172.32.0.0-191.255.255.255"),
            IPAddressRange.Parse("192.0.1.0-192.0.1.255"),
            IPAddressRange.Parse("192.0.3.0-192.88.98.255"),
            IPAddressRange.Parse("192.88.100.0-192.167.255.255"),
            IPAddressRange.Parse("192.169.0.0-198.17.255.255"),
            IPAddressRange.Parse("198.20.0.0-198.51.99.255"),
            IPAddressRange.Parse("198.51.101.0-203.0.112.255"),
            IPAddressRange.Parse("203.0.114.0-223.255.255.255")
        ];

        /// <summary>
        /// First iPV6
        /// </summary>
        public static readonly System.Net.IPAddress FirstIPV6 = System.Net.IPAddress.Parse("0000:0000:0000:0000:0000:0000:0000:0000");

        /// <summary>
        /// Last IPV6
        /// </summary>
        public static readonly System.Net.IPAddress LastIPV6 = System.Net.IPAddress.Parse("FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF");

        /// <summary>
        /// Internal IPV6 ranges
        /// </summary>
        public static readonly IReadOnlyCollection<IPAddressRange> InternalRangesIPV6 =
        [
            IPAddressRange.Parse("::-1FFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"), // loopbacks and locals
            //IPAddressRange.Parse("::FFFF:0:0-::FFFF:FFFF:FFFF"), // ipv4 mapped
            //IPAddressRange.Parse("100::-100:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"), // discard prefix
            //IPAddressRange.Parse("2001::-2001:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"), // teredo
            IPAddressRange.Parse("2001:10::-2001:2F:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"), // ORCHID
            IPAddressRange.Parse("2001:DB8::-2001:DB8:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"), // documentation
            //IPAddressRange.Parse("2002::-2002:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"), // 6to4
            IPAddressRange.Parse("FC00::/7"), // unique local (RFC 4193)
            IPAddressRange.Parse("FE80::/10"), // link local (RFC 4291)
            IPAddressRange.Parse("FEC0::/10"), // deprecated site local (RFC 3879)
            IPAddressRange.Parse("FF00::/8") // multicast (RFC 4291)
        ];

        /// <summary>
        /// Public ranges ipv6
        /// </summary>
        public static readonly IReadOnlyCollection<IPAddressRange> PublicRangesIPV6 = //InternalRangesIPV6.Invert(false).ToList();
        [
            IPAddressRange.Parse("2000::-2001:f:ffff:ffff:ffff:ffff:ffff:ffff"),
            IPAddressRange.Parse("2001:30::-2001:db7:ffff:ffff:ffff:ffff:ffff:ffff"),
            IPAddressRange.Parse("2001:db9::-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            IPAddressRange.Parse("fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
        ];

        /// <summary>
        /// All public ranges as comma separated string
        /// </summary>
        public static readonly string PublicRangesAll = string.Join(',', PublicRangesIPV4.Concat(PublicRangesIPV6));

        private static readonly List<IPV6Range> internalRangesIPV6Optimized = InternalRangesIPV6.Select(r => new IPV6Range(r)).ToList();

        /// <summary>
        /// An extension method to determine if an IP address is in a known private, local, documentation, or reserved range
        /// </summary>
        /// <param name="ip">The IP address that will be tested</param>
        /// <returns>Returns true if the IP is internal or null, false if it is external</returns>
        public static bool IsInternal(this System.Net.IPAddress ip)
        {
            try
            {
                if (ip == null)
                {
                    return false;
                }
                ip = ip.Clean();
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    uint value = ip.ToUInt32();
                    int idx = internalRangesIPV4Optimized.BinarySearch(new IPV4Range(value, value));
                    return idx >= 0;
                }
                else
                {
                    UInt128 value = ip.ToUInt128();
                    int idx = internalRangesIPV6Optimized.BinarySearch(new IPV6Range(value, value));
                    return idx >= 0;
                }
            }
            catch (System.Exception ex)
            {
                Logger.Warn("Invalid ip isinternal check: {0}, {1}", ip, ex);
                return true;
            }
        }

        private static bool IsLinkLocal(System.Net.IPAddress ip)
        {
            // not using Clean, it allocates a new ip to remove the scope id that ipv6 link-local usually has
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }
            return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? ip.IsIPv6LinkLocal
                : ip.ToUInt32() >> 16 == 0xA9FE; // 169.254.0.0/16
        }

        /// <summary>
        /// Get the local configured dns servers for this machine from all network interfaces
        /// </summary>
        /// <returns>All dns servers for this local machine</returns>
        public static IReadOnlyCollection<IPAddress> GetLocalDnsServers()
        {
            List<IPAddress> dnsServers = [];
            NetworkInterface[] networkInterfaces = NetworkInterface.GetAllNetworkInterfaces();

            foreach (NetworkInterface networkInterface in networkInterfaces)
            {
                if (networkInterface.OperationalStatus == OperationalStatus.Up)
                {
                    IPInterfaceProperties ipProperties = networkInterface.GetIPProperties();
                    IPAddressCollection dnsAddresses = ipProperties.DnsAddresses;
                    dnsServers.AddRange(dnsAddresses);
                }
            }

            return dnsServers;
        }

        /// <summary>
        /// Get computer mac address in hex.
        /// </summary>
        /// <returns>Mac address or empty string if no network adapter found</returns>
        public static string GetMacAddress()
        {
            const int minMacLength = 12;
            string macAddress = string.Empty;
            string possibleMacAddress;
            long maxSpeed = -1;
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                var props = nic.GetIPProperties();
                if (nic.OperationalStatus == OperationalStatus.Up && nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet)
                {
                    if (nic.Speed > maxSpeed && !string.IsNullOrEmpty(possibleMacAddress = nic.GetPhysicalAddress().ToString()) &&
                        possibleMacAddress.Length >= minMacLength)
                    {
                        maxSpeed = nic.Speed;
                        macAddress = possibleMacAddress;
                    }
                }
            }
            return macAddress;
        }

        /// <summary>
        /// Get all ips of local machine, in priority order.
        /// On Windows, priority is derived from a manually set 'Interface Metric' of the adapter, where a lower metric
        ///  means a higher priority. Adapters with an automatic metric have priority 0.
        /// On Linux, priority is currently ignored.
        /// </summary>
        /// <returns>All ips of local machine (key) and priority (value). Higher priority are sorted first.</returns>
        public static IReadOnlyCollection<KeyValuePair<System.Net.IPAddress, int>> GetIPAddressesByPriority()
        {
            Dictionary<System.Net.IPAddress, int> ips = [];
            foreach (NetworkInterface netInterface in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (netInterface.OperationalStatus == OperationalStatus.Up &&
                (
                    string.IsNullOrWhiteSpace(netInterface.Name) ||
                        (!netInterface.Name.Contains("loopback", System.StringComparison.OrdinalIgnoreCase) &&
                        !netInterface.Name.Contains("vEthernet (wsl)", StringComparison.OrdinalIgnoreCase)))
                )
                {
                    IPInterfaceProperties ipProps = netInterface.GetIPProperties();
                    var indexV4 = 0;
                    var indexV6 = 0;

                    // attempt to get priorities/metrics, ignoring exceptions
                    try
                    {
                        TryGetInterfaceMetric(netInterface.Id, true, out indexV4);
                        // this is not a real priority but leaving it for reference (it's routing table priority)
                        // indexV4 = ipProps.GetIPv4Properties().Index;
                    }
                    catch
                    {
                    }
                    try
                    {
                        TryGetInterfaceMetric(netInterface.Id, false, out indexV6);
                        // this is not a real priority but leaving it for reference (it's routing table priority)
                        // indexV6 = ipProps.GetIPv6Properties().Index;
                    }
                    catch
                    {
                    }

                    foreach (UnicastIPAddressInformation addr in ipProps.UnicastAddresses)
                    {
                        if (!addr.Address.IsLocalHost())
                        {
                            var cleanedIp = addr.Address.Clean();
                            if (!ips.ContainsKey(cleanedIp))
                            {
                                var metric = cleanedIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? indexV4 : indexV6;
                                var priority = InterfaceMetricToPriority(metric);
                                ips.Add(cleanedIp, priority);
                            }
                        }
                    }
                }
            }
            return [.. ips.OrderByDescending(i => i.Value).ThenBy(i => i.Key.AddressFamily)];
        }

        /// <summary>
        /// Convert a Windows interface metric to a priority. Windows prefers the lowest metric, priority prefers the highest value.
        /// </summary>
        /// <param name="metric">Interface metric, 0 if not set manually</param>
        /// <returns>Priority, 0 if the metric is not set</returns>
        public static int InterfaceMetricToPriority(int metric) => metric > 0 ? int.MaxValue - metric : 0;

        /// <summary>
        /// Attempt to retrieve the interface metric from an adapter id. Currently only works on Windows.
        /// </summary>
        /// <param name="adapterId">Adapter id</param>
        /// <param name="ipv4">Is this an ipv4 or ipv6 adapter?</param>
        /// <param name="metric">The result interface metric or 0 if not found</param>
        /// <returns>True if interface metric was retrieved, false otherwise</returns>
        public static bool TryGetInterfaceMetric(string adapterId, bool ipv4, out int metric)
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                // try getting the real value from the registry
                var typeKey = "Tcpip" + (ipv4 ? string.Empty : "6");
                using var interfacesKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{typeKey}\Parameters\Interfaces");
                foreach (string subKeyName in interfacesKey.GetSubKeyNames())
                {
                    using var subKey = interfacesKey.OpenSubKey(subKeyName);
                    if (subKey.Name.Contains(adapterId, System.StringComparison.OrdinalIgnoreCase))
                    {
                        string metricString;
                        int _tmpInt;

                        // try finding the same in sub keys, sometimes Windows makes a clone of the key as a child
                        foreach (string subkeyName2 in subKey.GetSubKeyNames())
                        {
                            using var subkey2 = subKey.OpenSubKey(subkeyName2);
                            metricString = subkey2.GetValue("InterfaceMetric")?.ToString();
                            if (int.TryParse(metricString, out _tmpInt))
                            {
                                metric = _tmpInt;
                                return true;
                            }
                        }

                        metricString = subKey.GetValue("InterfaceMetric")?.ToString();
                        if (int.TryParse(metricString, out _tmpInt))
                        {
                            metric = _tmpInt;
                            return true;
                        }

                        break;
                    }
                }
            }
            metric = 0;
            return false;
        }

        /// <summary>
        /// Get all ip addresses of the machine, in sorted order,
        /// putting link-local addresses last,
        /// then sorting by priority (highest first),
        /// then ipv4 before ipv6,
        /// then external before internal (reversed if preferInternal is true),
        /// then finally by ip itself
        /// </summary>
        /// <param name="ipAddresses">The ip addresses to sort, or null to query the hardware on the machine</param>
        /// <param name="preferInternal">Whether to prefer internal ip addresses</param>
        /// <returns>IP addresses</returns>
        public static IEnumerable<System.Net.IPAddress> GetSortedIPAddresses(
            IEnumerable<KeyValuePair<string, int>> ipAddresses = null, bool preferInternal = false)
        {
            try
            {
                List<KeyValuePair<System.Net.IPAddress, int>> collection;
                if (ipAddresses is null)
                {
                    collection = [.. GetIPAddressesByPriority()];
                }
                else
                {
                    collection = ipAddresses.Select(o => new KeyValuePair<System.Net.IPAddress, int>(System.Net.IPAddress.Parse(o.Key), o.Value)).ToList();
                }
                collection.Sort((ip1, ip2) =>
                {
                    // link-local means the adapter has no real address, so it is only used if there is nothing else
                    int linkLocal1 = IsLinkLocal(ip1.Key) ? 1 : 0;
                    int linkLocal2 = IsLinkLocal(ip2.Key) ? 1 : 0;
                    if (linkLocal1 != linkLocal2)
                    {
                        return linkLocal1.CompareTo(linkLocal2);
                    }
                    int priority1 = ip1.Value;
                    int priority2 = ip2.Value;
                    if (priority1 != priority2)
                    {
                        return priority2.CompareTo(priority1);
                    }
                    int family1 = ip1.Key.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 1 : 0;
                    int family2 = ip2.Key.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 1 : 0;
                    if (family1 != family2)
                    {
                        return family1.CompareTo(family2);
                    }
                    int internal1 = ip1.Key.IsInternal() ? 1 : 0;
                    int internal2 = ip2.Key.IsInternal() ? 1 : 0;
                    if (internal1 != internal2)
                    {
                        return preferInternal ? internal2.CompareTo(internal1) : internal1.CompareTo(internal2);
                    }
                    return ip1.Key.CompareTo(ip2.Key);
                });
                return collection.Select(c => c.Key);
            }
            catch
            {
                // non-fatal
            }
            return [];
        }
    }
}
