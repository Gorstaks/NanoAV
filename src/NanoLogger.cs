using System;
using System.Diagnostics;
using System.IO;
using System.Text;

namespace NanoAV
{
    // Write-Log + Clear-ProcessMemory equivalents. File only: the service has no console.
    internal static class Logger
    {
        private static readonly object LogLock = new object();

        public static void Log(string message)
        {
            string logLine = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " | " + message;

            lock (LogLock)
            {
                try
                {
                    Directory.CreateDirectory(Config.BaseDirectory);

                    FileInfo fi = new FileInfo(Config.LogFile);
                    if (fi.Exists && fi.Length >= (long)Config.MaxLogSizeMB * 1024 * 1024)
                    {
                        string archive = Path.Combine(Config.BaseDirectory,
                            "NanoAV_log_" + DateTime.Now.ToString("yyyy-MM-dd_HHmmss") + ".txt");
                        File.Move(Config.LogFile, archive);
                    }

                    File.AppendAllText(Config.LogFile, logLine + Environment.NewLine, new UTF8Encoding(false));
                }
                catch { }
            }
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
