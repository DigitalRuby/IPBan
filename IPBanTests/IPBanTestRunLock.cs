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

using NUnit.Framework;

using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;

/// <summary>
/// Allows only one test process at a time. Tests share the output folder (nlog.config, logfile.txt, ipban.sqlite, etc.)
/// and the firewall of the computer, so a second process waits here until the first one exits.
/// This class has no namespace so that it applies to every test in the assembly.
/// </summary>
[SetUpFixture]
public sealed class IPBanTestRunLock
{
    private static readonly TimeSpan maxWait = TimeSpan.FromMinutes(15.0);

    // never disposed, the operating system releases it when the process exits, including after a crash
    // releasing it sooner would be too early, as the logger can keep logfile.txt open until the process exits
    private static FileStream lockFile;

    /// <summary>
    /// Wait for any other test process to exit
    /// </summary>
    /// <returns>Task</returns>
    [OneTimeSetUp]
    public async Task WaitForOtherTestProcess()
    {
        if (lockFile is not null)
        {
            return;
        }

        // in the temp folder, not the output folder, as debug and release builds share the same firewall
        string path = Path.Combine(Path.GetTempPath(), "ipban_tests_" + Environment.UserName + ".lock");
        Stopwatch timer = Stopwatch.StartNew();
        bool waiting = false;
        while (true)
        {
            try
            {
                lockFile = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                return;
            }
            catch (IOException ex)
            {
                if (timer.Elapsed > maxWait)
                {
                    throw new TimeoutException("Another test process did not exit in time, lock file: " + path, ex);
                }
                if (!waiting)
                {
                    waiting = true;
                    TestContext.Progress.WriteLine("Waiting for another IPBan test process to exit...");
                }
            }
            await Task.Delay(250);
        }
    }
}
