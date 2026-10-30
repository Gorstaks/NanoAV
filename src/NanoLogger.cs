using System;
using System.Diagnostics;
using System.IO;
using System.Text;

namespace NanoAV
{
    // Write-Log + Clear-ProcessMemory equivalents.
    // Enhanced with color output like Grok.ps1's Write-GLog
    internal static class Logger
    {
        private static readonly object LogLock = new object();

        public static void Log(string message)
        {
            string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            string logLine = timestamp + " | " + message;

            lock (LogLock)
            {
                try
                {
                    File.AppendAllText(Config.LogFile, logLine + Environment.NewLine, new UTF8Encoding(false));
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[LOG ERROR] " + ex.Message);
                }
            }

            Console.WriteLine(logLine);
            WriteColorToConsole(message);

            try
            {
                if (File.Exists(Config.LogFile))
                {
                    long size = new FileInfo(Config.LogFile).Length;
                    if (size >= (long)Config.MaxLogSizeMB * 1024 * 1024)
                    {
                        string archive = Path.Combine(Config.BaseDirectory,
                            "NanoAV_log_" + DateTime.Now.ToString("yyyy-MM-dd_HHmmss") + ".txt");
                        try { File.Move(Config.LogFile, archive); } catch { }
                    }
                }
            }
            catch { }
        }

        private static void WriteColorToConsole(string message)
        {
            try
            {
                string lower = message.ToLowerInvariant();
                ConsoleColor originalColor = Console.ForegroundColor;
                
                if (message.Contains("[ALERT]") || message.Contains("CRITICAL") || 
                    lower.Contains("critical") || lower.Contains("error") || lower.Contains("threat"))
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                }
                else if (message.Contains("[WARN]") || message.Contains("WARNING") ||
                         lower.Contains("warn") || lower.Contains("suspicious"))
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                }
                else if (message.Contains("[CYAN]") || message.Contains("INFO") ||
                         lower.Contains("info") || lower.Contains("scan"))
                {
                    Console.ForegroundColor = ConsoleColor.Cyan;
                }
                else if (lower.Contains("whitelist") || lower.Contains("allowed"))
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                }
                else if (lower.Contains("quarantine"))
                {
                    Console.ForegroundColor = ConsoleColor.Magenta;
                }
                
                Console.WriteLine(message);
                Console.ForegroundColor = originalColor;
            }
            catch { }
        }

        public static void LogAlert(string message)
        {
            Log(string.Format("[ALERT] {0}", message));
        }

        public static void LogWarn(string message)
        {
            Log(string.Format("[WARN] {0}", message));
        }

        public static void LogInfo(string message)
        {
            Log(string.Format("[INFO] {0}", message));
        }

        public static void LogCyan(string message)
        {
            Log(string.Format("[CYAN] {0}", message));
        }

        public static void LogQuarantine(string message)
        {
            Log(string.Format("[QUARANTINE] {0}", message));
        }

        // GC.Collect + working-set trim, mirrors Clear-ProcessMemory.
        public static void ClearProcessMemory()
        {
            try
            {
                System.Runtime.GCSettings.LargeObjectHeapCompactionMode =
                    System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
            }
            catch { }

            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();

            try
            {
                Native.EmptyWorkingSet(Process.GetCurrentProcess().Handle);
            }
            catch { }
        }
    }
}
