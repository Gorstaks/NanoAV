using System;
using System.Collections.Generic;
using System.IO;

namespace NanoAV
{
    // Whitelist management - mirrors Add-ToWhitelist from Grok.ps1
    // Supports file hashes and process names
    internal static class WhitelistManager
    {
        private static readonly object Lock = new object();
        private static HashSet<string> WhitelistedHashes = new HashSet<string>();
        private static HashSet<string> WhitelistedProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private static HashSet<string> AllowedDomains = new HashSet<string>();
        private static HashSet<string> AllowedIPs = new HashSet<string>();

        public static void Load()
        {
            lock (Lock)
            {
                try
                {
                    if (File.Exists(Config.WhitelistFile))
                    {
                        // Simple format: one entry per line
                        // Type:Value (e.g., H:abc123..., P:process.exe, D:domain.com, I:1.2.3.4)
                        var lines = File.ReadAllLines(Config.WhitelistFile);
                        foreach (var line in lines)
                        {
                            if (string.IsNullOrWhiteSpace(line)) continue;
                            
                            if (line.StartsWith("H:"))
                            {
                                WhitelistedHashes.Add(line.Substring(2).ToLowerInvariant());
                            }
                            else if (line.StartsWith("P:"))
                            {
                                WhitelistedProcesses.Add(line.Substring(2).ToLowerInvariant().Replace(".exe", ""));
                            }
                            else if (line.StartsWith("D:"))
                            {
                                AllowedDomains.Add(line.Substring(2).ToLowerInvariant());
                            }
                            else if (line.StartsWith("I:"))
                            {
                                AllowedIPs.Add(line.Substring(2).ToLowerInvariant());
                            }
                        }
                        Logger.Log(string.Format("Loaded whitelist: {0} hashes, {1} processes", WhitelistedHashes.Count, WhitelistedProcesses.Count));
                    }
                }
                catch (Exception ex)
                {
                    Logger.Log(string.Format("Failed to load whitelist: {0}", ex.Message));
                    InitializeEmpty();
                }
            }
        }

        private static void InitializeEmpty()
        {
            WhitelistedHashes = new HashSet<string>();
            WhitelistedProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AllowedDomains = new HashSet<string>();
            AllowedIPs = new HashSet<string>();
            Save();
        }

        public static void Save()
        {
            lock (Lock)
            {
                try
                {
                    var lines = new List<string>();
                    foreach (var hash in WhitelistedHashes)
                    {
                        lines.Add("H:" + hash);
                    }
                    foreach (var proc in WhitelistedProcesses)
                    {
                        lines.Add("P:" + proc);
                    }
                    foreach (var domain in AllowedDomains)
                    {
                        lines.Add("D:" + domain);
                    }
                    foreach (var ip in AllowedIPs)
                    {
                        lines.Add("I:" + ip);
                    }
                    
                    File.WriteAllLines(Config.WhitelistFile, lines);
                    Logger.Log(string.Format("Saved whitelist: {0} hashes, {1} processes", WhitelistedHashes.Count, WhitelistedProcesses.Count));
                }
                catch (Exception ex)
                {
                    Logger.Log(string.Format("Failed to save whitelist: {0}", ex.Message));
                }
            }
        }

        public static void AddHash(string filePath, string reason = "Manual", string category = "Approved")
        {
            lock (Lock)
            {
                try
                {
                    string hash = FileScanner.GetFileHash(filePath);
                    if (!string.IsNullOrEmpty(hash))
                    {
                        WhitelistedHashes.Add(hash.ToLowerInvariant());
                        Logger.Log(string.Format("[WHITELIST] Added file to whitelist: {0} (Hash: {1})", filePath, hash));
                        Save();
                        Alerts.Send("Informational", "File whitelisted", string.Format("{0} - {1}", filePath, reason));
                    }
                }
                catch (Exception ex)
                {
                    Logger.Log(string.Format("Failed to add to whitelist: {0}", ex.Message));
                }
            }
        }

        public static void AddProcess(string processName, string reason = "Manual", string category = "Approved")
        {
            lock (Lock)
            {
                processName = processName.ToLowerInvariant().Replace(".exe", "");
                if (!WhitelistedProcesses.Contains(processName))
                {
                    WhitelistedProcesses.Add(processName);
                    Logger.Log(string.Format("[WHITELIST] Added process to whitelist: {0}", processName));
                    Save();
                }
            }
        }

        public static void AddDomain(string domain)
        {
            lock (Lock)
            {
                domain = domain.ToLowerInvariant().Replace("https://", "").Replace("http://", "").Replace("/", "");
                if (domain.Contains(":"))
                {
                    domain = domain.Split(':')[0];
                }
                
                if (!AllowedDomains.Contains(domain))
                {
                    AllowedDomains.Add(domain);
                    Logger.Log(string.Format("[WHITELIST] Added domain to whitelist: {0}", domain));
                    
                    // Resolve and add IPs
                    try
                    {
                        var addresses = System.Net.Dns.GetHostAddresses(domain);
                        foreach (var addr in addresses)
                        {
                            string ip = addr.ToString();
                            if (!AllowedIPs.Contains(ip))
                            {
                                AllowedIPs.Add(ip);
                                Logger.Log(string.Format("  Resolved IP: {0}", ip));
                            }
                        }
                    }
                    catch { }
                    
                    Save();
                }
            }
        }

        public static void AddIP(string ip)
        {
            lock (Lock)
            {
                if (!AllowedIPs.Contains(ip))
                {
                    AllowedIPs.Add(ip);
                    Logger.Log(string.Format("[WHITELIST] Added IP to whitelist: {0}", ip));
                    Save();
                }
            }
        }

        public static bool IsWhitelistedHash(string filePath)
        {
            lock (Lock)
            {
                try
                {
                    string hash = FileScanner.GetFileHash(filePath);
                    if (!string.IsNullOrEmpty(hash))
                    {
                        return WhitelistedHashes.Contains(hash.ToLowerInvariant());
                    }
                }
                catch { }
                return false;
            }
        }

        public static bool IsWhitelistedProcess(string processName)
        {
            lock (Lock)
            {
                return WhitelistedProcesses.Contains(processName.ToLowerInvariant().Replace(".exe", ""));
            }
        }

        public static bool IsAllowedDomain(string domain)
        {
            lock (Lock)
            {
                return AllowedDomains.Contains(domain.ToLowerInvariant());
            }
        }

        public static bool IsAllowedIP(string ip)
        {
            lock (Lock)
            {
                return AllowedIPs.Contains(ip);
            }
        }
    }
}
