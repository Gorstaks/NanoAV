using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;

namespace NanoAV
{
    // Thread-safe threat response queue with severity handling
    // Mirrors Add-ThreatToResponseQueue from Grok.ps1
    internal static class ResponseQueue
    {
        private static readonly ConcurrentQueue<ThreatEntry> Queue = new ConcurrentQueue<ThreatEntry>();
        private static readonly HashSet<string> ProcessedThreats = new HashSet<string>();
        private static readonly object Lock = new object();

        public static void Enqueue(string threatType, string threatPath, string severity, Dictionary<string, string> details = null)
        {
            if (Queue.Count >= Config.MaxResponseQueueSize)
            {
                Logger.Log("ResponseQueue full, dropping oldest threat");
                ThreatEntry dummy;
                Queue.TryDequeue(out dummy);
            }

            var entry = new ThreatEntry
            {
                ThreatType = threatType,
                ThreatPath = threatPath,
                Severity = severity,
                Timestamp = DateTime.Now,
                Details = details ?? new Dictionary<string, string>()
            };

            string key = string.Format("{0}:{1}:{2}", threatType, threatPath, entry.Timestamp.Ticks);
            if (!ProcessedThreats.Add(key))
            {
                // Already processed
                return;
            }

            Queue.Enqueue(entry);
            Logger.Log(string.Format("Queued threat: {0} - {1} (Severity: {2}). Queue size: {3}", threatType, threatPath, severity, Queue.Count));
        }

        public static bool TryDequeue(out ThreatEntry entry)
        {
            return Queue.TryDequeue(out entry);
        }

        public static int Count
        {
            get { return Queue.Count; }
        }

        public static void ProcessAll()
        {
            var toProcess = new List<ThreatEntry>();
            while (true)
            {
                ThreatEntry entry;
                if (Queue.TryDequeue(out entry))
                {
                    toProcess.Add(entry);
                }
                else
                {
                    break;
                }
            }

            foreach (var threat in toProcess)
            {
                HandleThreat(threat);
            }
        }

        private static void HandleThreat(ThreatEntry threat)
        {
            try
            {
                switch (threat.ThreatType)
                {
                    case "MemoryAnomaly":
                        HandleMemoryAnomaly(threat);
                        break;
                    case "C2Connection":
                        HandleC2Connection(threat);
                        break;
                    case "FileThreat":
                        HandleFileThreat(threat);
                        break;
                    default:
                        Logger.Log(string.Format("Unknown threat type: {0}", threat.ThreatType));
                        break;
                }
            }
            catch (Exception ex)
            {
                Logger.Log(string.Format("Error handling threat: {0}", ex.Message));
            }
        }

        private static void HandleMemoryAnomaly(ThreatEntry threat)
        {
            int pid;
            if (int.TryParse(threat.ThreatPath, out pid))
            {
                try
                {
                    var process = Process.GetProcessById(pid);
                    if (process != null)
                    {
                        string details = threat.Details.ContainsKey("ThreatScore") ? 
                            threat.Details["ThreatScore"] : "N/A";
                        Alerts.Send("CRITICAL", "Memory anomaly detected", 
                            string.Format("{0} (PID: {1}) - Score: {2}", process.ProcessName, pid, details));
                        
                        if (threat.Severity == "Critical" && Config.Audit)
                        {
                            Logger.Log(string.Format("AUDIT: would terminate process with critical memory anomalies (PID: {0})", pid));
                        }
                        else if (threat.Severity == "Critical")
                        {
                            process.Kill();
                            Logger.Log(string.Format("Terminated process with critical memory anomalies (PID: {0})", pid));
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Log(string.Format("Failed to handle memory anomaly for PID {0}: {1}", pid, ex.Message));
                }
            }
        }

        private static void HandleC2Connection(ThreatEntry threat)
        {
            string details = threat.Details.ContainsKey("Details") ? threat.Details["Details"] : "N/A";
            Alerts.Send("HIGH", "Suspicious C2 connection detected", details);
            
            string remoteAddress;
            if (threat.Details.TryGetValue("RemoteAddress", out remoteAddress))
            {
                C2Engine.BlockRemoteC2Ip(remoteAddress, "Response queue action");
            }
        }

        private static void HandleFileThreat(ThreatEntry threat)
        {
            string details = threat.Details.ContainsKey("Details") ? threat.Details["Details"] : "N/A";
            Alerts.Send("HIGH", "Malicious file detected", details);
            
            string reason = threat.Details.ContainsKey("Reason") ? threat.Details["Reason"] : "Response queue action";
            
            if (FileScanner.IsFileLocked(threat.ThreatPath))
            {
                FileScanner.StopProcessesUsingFile(threat.ThreatPath);
            }
            
            FileScanner.MoveToQuarantine(threat.ThreatPath, reason);
        }
    }

    internal class ThreatEntry
    {
        public string ThreatType { get; set; }
        public string ThreatPath { get; set; }
        public string Severity { get; set; }
        public DateTime Timestamp { get; set; }
        public Dictionary<string, string> Details { get; set; }
    }
}
