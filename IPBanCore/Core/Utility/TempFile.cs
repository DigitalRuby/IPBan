using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace DigitalRuby.IPBanCore;

/// <summary>
/// A temp file
/// </summary>
public sealed class TempFile : IDisposable
{
    /// <summary>
    /// Gets the full path of the temp directory used for storing temporary files.
    /// </summary>
    public static string TempDirectory { get; }

    static TempFile()
    {
        var tempFolder = Path.GetTempPath();
        if (string.IsNullOrWhiteSpace(tempFolder))
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                tempFolder = @"c:\temp";
            }
            else
            {
                tempFolder = "/tmp";
            }
        }

        var exeLoc = AppContext.BaseDirectory;
        if (string.IsNullOrWhiteSpace(exeLoc))
        {
            exeLoc = Guid.NewGuid().ToString("N");
        }
        
        // generate sub dir name from exeLoc using hash
        var hashBytes = MD5.HashData(System.Text.Encoding.UTF8.GetBytes(exeLoc));
        var hashString = Convert.ToHexString(hashBytes);
        
        // the directory must be unique per process, on a service restart the old process can still be exiting, and
        // deleting its temp directory, after the new process has started writing files
        string prefix = hashString + "_";
        TempDirectory = Path.Combine(tempFolder, prefix + Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        DeleteTempDirectory();
        DeleteStaleDirectories(tempFolder, prefix);
        Directory.CreateDirectory(TempDirectory);
        AppDomain.CurrentDomain.ProcessExit += (s, e) => DeleteTempDirectory();
    }

    /// <summary>
    /// Constructor. Creates the file name but does not create the file itself.
    /// </summary>
    /// <param name="name">File name without path (null to generate one)</param>
    public TempFile(string name = null)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            name = Guid.NewGuid().ToString("N") + ".tmp";
        }
        FullName = Path.Combine(TempDirectory, name);
    }

    /// <summary>
    /// Finalizer (calls Dispose)
    /// </summary>
    ~TempFile()
    {
        Dispose();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        GC.SuppressFinalize(this);
        try
        {
            ExtensionMethods.FileDeleteWithRetry(FullName);
        }
        catch
        {
        }
    }

    /// <inheritdoc />
    public override string ToString()
    {
        return FullName;
    }

    /// <summary>
    /// Implicit conversion to string (full path)
    /// </summary>
    /// <param name="tempFile">Temp file</param>
    public static implicit operator string(TempFile tempFile)
    {
        return tempFile.FullName;
    }

    /// <summary>
    /// Get temp file name with full path. The file is not created, just the name is generated. Caller is responsible for deleting the file when done.
    /// </summary>
    /// <returns>Temp file name</returns>
    public static string GetTempFileName()
    {
        return Path.Combine(TempDirectory, Guid.NewGuid().ToString("N") + ".tmp");
    }

    /// <summary>
    /// Delete directories left behind by processes that are no longer running
    /// </summary>
    /// <param name="parentDirectory">Directory to search</param>
    /// <param name="prefix">Directory name prefix, only directories named with this prefix followed by a process id are considered</param>
    public static void DeleteStaleDirectories(string parentDirectory, string prefix)
    {
        try
        {
            foreach (string directory in Directory.GetDirectories(parentDirectory, prefix + "*"))
            {
                if (int.TryParse(Path.GetFileName(directory)[prefix.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out int processId) &&
                    !IsProcessRunning(processId))
                {
                    try
                    {
                        Directory.Delete(directory, true);
                    }
                    catch
                    {
                        // in use or no access, try again next time
                    }
                }
            }
        }
        catch
        {
            // cleanup is best effort
        }
    }

    private static bool IsProcessRunning(int processId)
    {
        try
        {
            using Process process = Process.GetProcessById(processId);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch
        {
            // unable to determine, assume running
            return true;
        }
    }

    /// <summary>
    /// Deletes the TempDirectory.
    /// </summary>
    private static void DeleteTempDirectory()
    {
        if (Directory.Exists(TempDirectory))
        {
            try
            {
                Directory.Delete(TempDirectory, true);
            }
            catch
            {
            }
        }
    }

    /// <summary>
    /// Full path to the temp file
    /// </summary>
    public string FullName { get; }
}
