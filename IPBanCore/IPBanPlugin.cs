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

using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace DigitalRuby.IPBanCore
{
    /// <summary>
    /// IPBan integration for external applications
    /// </summary>
    public static class IPBanPlugin
    {
        private static readonly EventLog eventLog;

        /// <summary>
        /// Optional error handler
        /// </summary>
        public static Action<Exception> ErrorHandler { get; set; }

        /// <summary>
        /// Process name
        /// </summary>
        public static string ProcessName { get; }

        /// <summary>
        /// Static constructor
        /// </summary>
        static IPBanPlugin()
        {
            try
            {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    eventLog = new EventLog("Application", Environment.MachineName, "IPBanCustom");
                }
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                {
                    Directory.CreateDirectory("/var/log");
                }
                using Process p = Process.GetCurrentProcess();
                ProcessName = p.ProcessName;
            }
            catch (Exception ex)
            {
                Logger.Error($"Error in {nameof(IPBanPlugin)} static constructor", ex);
            }
        }

        /// <summary>
        /// Replace characters that are separators in the log format
        /// </summary>
        /// <param name="value">Value</param>
        /// <returns>Cleaned value</returns>
        public static string Clean(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return value;
            }
            char[] chars = value.ToCharArray();
            for (int i = 0; i < chars.Length; i++)
            {
                if (chars[i] == ',' || char.IsControl(chars[i]) || chars[i] == '\u2028' || chars[i] == '\u2029')
                {
                    chars[i] = '_';
                }
            }
            return new string(chars);
        }

        /// <summary>
        /// Log a failed login attempt to IPBan
        /// </summary>
        /// <param name="source">Source, i.e. RDP, SMTP, FTP, etc.</param>
        /// <param name="userName">User name if known</param>
        /// <param name="remoteIpAddress">The remote ip address that failed to login</param>
        public static void IPBanLoginFailed(string source, string userName, string remoteIpAddress)
        {
            try
            {
                // Windows
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    string data = $"{DateTime.UtcNow:u}, ipban failed login, ip address: {Clean(remoteIpAddress)}, source: {Clean(source)}, user: {Clean(userName)}";
                    eventLog.WriteEntry(data, EventLogEntryType.Warning);
                }
                // MAC
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    // not yet supported
                }
                // Linux
                else if (Directory.Exists(@"/var/log"))
                {
                    File.AppendAllText($"/var/log/ipbancustom_{ProcessName}.log", $"{DateTime.UtcNow:u}, ipban failed login, ip address: {Clean(remoteIpAddress)}, source: {Clean(source)}, user: {Clean(userName)}\n");
                }
            }
            catch (Exception ex)
            {
                ErrorHandler?.Invoke(ex);
            }
        }

        /// <summary>
        /// Log a successful login attempt to IPBan
        /// </summary>
        /// <param name="source">Source, i.e. RDP, SMTP, FTP, etc.</param>
        /// <param name="userName">User name if known</param>
        /// <param name="remoteIpAddress">The remote ip address that succeeded to login</param>
        public static void IPBanLoginSucceeded(string source, string userName, string remoteIpAddress)
        {
            try
            {
                // Windows
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    string data = $"{DateTime.UtcNow:u}, ipban success login, ip address: {Clean(remoteIpAddress)}, source: {Clean(source)}, user: {Clean(userName)}";
                    eventLog.WriteEntry(data, EventLogEntryType.Warning);
                }
                // MAC
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    // not yet supported
                }
                // Linux
                else if (Directory.Exists(@"/var/log"))
                {
                    using Process currentProcess = Process.GetCurrentProcess();
                    string processName = currentProcess.ProcessName;
                    File.AppendAllText($"/var/log/ipbancustom_{ProcessName}.log", $"{DateTime.UtcNow:u}, ipban success login, ip address: {Clean(remoteIpAddress)}, source: {Clean(source)}, user: {Clean(userName)}\n");
                }
            }
            catch (Exception ex)
            {
                ErrorHandler?.Invoke(ex);
            }
        }
    }
}
