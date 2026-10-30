using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Threading;

namespace NanoAV
{
    /// <summary>
    /// DNS query monitoring for beaconing/tunneling detection
    /// Monitors DNS queries for high-entropy domains and rapid query volume
    /// </summary>
    internal class NanoDnsMonitor
    {
        private readonly ConcurrentDictionary<string, DomainStats> _domainStats;
        private readonly HashSet<string> _trustedDomains;
        private readonly HashSet<string> _localHostNames;
        
        private readonly NanoThreatFox _threatFox;
        private readonly NanoCorrelation _correlation;
        
        private const int RapidQueryThreshold = 50;
        private const double EntropyThreshold = 4.0;
        private const int PollIntervalSeconds = 15;
        
        private Thread _monitorThread;
        private CancellationTokenSource _cts;
        private bool _isRunning = false;
        
        public NanoDnsMonitor(NanoThreatFox threatFox, NanoCorrelation correlation)
        {
            _domainStats = new ConcurrentDictionary<string, DomainStats>(StringComparer.OrdinalIgnoreCase);
            _threatFox = threatFox;
            _correlation = correlation;
            
            _trustedDomains = BuildTrustedDomains();
            _localHostNames = BuildLocalHostNames();
        }
        
        /// <summary>
        /// Start the DNS monitoring
        /// </summary>
        public void Start()
        {
            if (_isRunning) return;
            
            _cts = new CancellationTokenSource();
            _monitorThread = new Thread(MonitorLoop)
            {
                IsBackground = true,
                Name = "NanoDnsMonitor"
            };
            _monitorThread.Start();
            
            _isRunning = true;
            Logger.Log("DNS Monitor started");
        }
        
        /// <summary>
        /// Stop the DNS monitoring
        /// </summary>
        public void Stop()
        {
            if (!_isRunning) return;
            
            _cts.Cancel();
            if (_monitorThread != null)
            {
                _monitorThread.Join(TimeSpan.FromSeconds(5));
            }
            
            _isRunning = false;
            Logger.Log("DNS Monitor stopped");
        }
        
        /// <summary>
        /// Process a DNS query (called externally when DNS events are received)
        /// </summary>
        public void ProcessDnsQuery(string domain, int pid)
        {
            if (string.IsNullOrWhiteSpace(domain) || domain == ".") return;
            if (_localHostNames.Contains(domain)) return;
            
            string baseDomain = GetBaseDomain(domain);
            
            if (_trustedDomains.Contains(baseDomain)) return;
            
            // Check ThreatFox
            if (_threatFox != null && _threatFox.IsMaliciousDomain(domain))
            {
                ThreatIoc ioc = _threatFox.GetDomainIoc(domain);
                string reason = "matched ThreatFox IOC";
                if (ioc != null)
                {
                    reason = "matched ThreatFox IOC (malware: " + (ioc.Malware ?? "unknown") + ", confidence: " + ioc.Confidence + ")";
                }
                
                Logger.Log("DNS THREATFOX MATCH: " + domain + " (PID " + pid + ") - " + reason);
                
                if (_correlation != null)
                {
                    _correlation.RegisterSignal(new DetectionSignal
                    {
                        ProcessId = pid,
                        ProcessName = GetProcessName(pid),
                        SignalType = SignalType.NetworkC2,
                        RuleName = "DNS: ThreatFox Known-Malicious Domain",
                        Confidence = (double)Math.Min(1.0, ioc.Confidence / 100.0),
                        Tier = DetectionTier.Tier1,
                        Evidence = "DNS query for '" + domain + "' matched ThreatFox IOC",
                        Reasoning = "The queried domain is listed in the ThreatFox threat intelligence database"
                    });
                }
            }
            
            // Update stats
            DomainStats stats;
            if (!_domainStats.TryGetValue(baseDomain, out stats))
            {
                stats = new DomainStats();
                _domainStats.TryAdd(baseDomain, stats);
            }
            stats.QueryCount++;
            stats.LastSeen = DateTime.Now;
            
            // Rapid query detection
            if (stats.QueryCount >= RapidQueryThreshold && !stats.Alerted)
            {
                stats.Alerted = true;
                
                Logger.Log("DNS RAPID QUERY: " + baseDomain + " - " + stats.QueryCount + " queries");
                
                if (_correlation != null)
                {
                    _correlation.RegisterSignal(new DetectionSignal
                    {
                        ProcessId = pid,
                        ProcessName = "SYSTEM",
                        SignalType = SignalType.NetworkC2,
                        RuleName = "DNS: Rapid Query Volume (Beaconing/Tunneling)",
                        Confidence = 0.75,
                        Tier = DetectionTier.Tier1,
                        Evidence = "Base domain '" + baseDomain + "' received " + stats.QueryCount + " queries in current window",
                        Reasoning = "High volume of DNS queries to single domain detected"
                    });
                }
            }
            
            // DGA detection
            string[] labels = domain.Split('.');
            if (labels.Length > 2)
            {
                string subdomain = labels[0];
                if (subdomain.Length > 12)
                {
                    double entropy = CalculateEntropy(subdomain);
                    if (entropy > EntropyThreshold)
                    {
                        Logger.Log("DNS HIGH ENTROPY: " + domain + " - entropy=" + entropy.ToString("F2"));
                        
                        if (_correlation != null)
                        {
                            _correlation.RegisterSignal(new DetectionSignal
                            {
                                ProcessId = pid,
                                ProcessName = "SYSTEM",
                                SignalType = SignalType.NetworkC2,
                                RuleName = "DNS: High-Entropy Subdomain (DGA Indicator)",
                                Confidence = 0.65,
                                Tier = DetectionTier.Tier2,
                                Evidence = "Domain '" + domain + "' has high-entropy subdomain (entropy=" + entropy.ToString("F2") + ")",
                                Reasoning = "High entropy subdomain may indicate DGA-generated domain"
                            });
                        }
                    }
                }
            }
            
            // Prune old stats periodically
            if (stats.QueryCount > 0 && stats.LastSeen.AddMinutes(-5) < DateTime.Now)
            {
                DomainStats removed;
                _domainStats.TryRemove(baseDomain, out removed);
            }
        }
        
        private void MonitorLoop()
        {
            while (_cts != null && !_cts.Token.IsCancellationRequested)
            {
                try
                {
                    // Check for ThreatFox refresh
                    if (_threatFox != null)
                    {
                        _threatFox.CheckAndRefresh();
                    }
                    
                    Thread.Sleep(PollIntervalSeconds * 1000);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Logger.Log("DNS Monitor error: " + ex.Message);
                }
            }
        }
        
        private double CalculateEntropy(string s)
        {
            if (string.IsNullOrEmpty(s)) return 0;
            
            var freq = new Dictionary<char, int>();
            foreach (char c in s)
            {
                if (freq.ContainsKey(c))
                {
                    freq[c]++;
                }
                else
                {
                    freq[c] = 1;
                }
            }
            
            double entropy = 0;
            int length = s.Length;
            
            foreach (int count in freq.Values)
            {
                double p = (double)count / length;
                if (p > 0)
                {
                    entropy -= p * (Math.Log(p) / Math.Log(2));
                }
            }
            
            return entropy;
        }
        
        private static string GetBaseDomain(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return domain;
            
            string[] parts = domain.TrimEnd('.').Split('.');
            if (parts.Length >= 2)
            {
                return parts[parts.Length - 2] + "." + parts[parts.Length - 1];
            }
            return domain;
        }
        
        private static string GetProcessName(int pid)
        {
            if (pid <= 0) return "SYSTEM";
            
            try
            {
                using (Process proc = Process.GetProcessById(pid))
                {
                    return proc.ProcessName;
                }
            }
            catch
            {
                return "unknown";
            }
        }
        
        private static HashSet<string> BuildTrustedDomains()
        {
            var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "windowsupdate.com",
                "windows.com",
                "microsoft.com",
                "office.com",
                "office365.com",
                "live.com",
                "gorstak.eu",
                "circl.lu",
                "hashlookup.circl.lu",
                "abuse.ch",
                "mb-api.abuse.ch"
            };
            return domains;
        }
        
        private static HashSet<string> BuildLocalHostNames()
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "localhost",
                "wpad"
            };
            
            try
            {
                names.Add(Dns.GetHostName());
            }
            catch { }
            
            try
            {
                names.Add(Environment.MachineName);
            }
            catch { }
            
            return names;
        }
    }
    
    /// <summary>
    /// Domain statistics for monitoring
    /// </summary>
    internal class DomainStats
    {
        public int QueryCount;
        public DateTime LastSeen;
        public bool Alerted;
        
        public DomainStats()
        {
            LastSeen = DateTime.Now;
        }
    }
    
    /// <summary>
    /// Detection signal for correlation
    /// </summary>
    internal class DetectionSignal
    {
        public int ProcessId { get; set; }
        public string ProcessName { get; set; }
        public SignalType SignalType { get; set; }
        public string RuleName { get; set; }
        public double Confidence { get; set; }
        public DetectionTier Tier { get; set; }
        public string Evidence { get; set; }
        public string Reasoning { get; set; }
        public DateTime Timestamp { get; set; }
        public Dictionary<string, string> Metadata { get; set; }
        
        public DetectionSignal()
        {
            Timestamp = DateTime.Now;
            Metadata = new Dictionary<string, string>();
        }
    }
    
    /// <summary>
    /// Signal type classification
    /// </summary>
    internal enum SignalType
    {
        Unknown,
        NetworkC2,
        CredentialTheft,
        Ransomware,
        ProcessInjection,
        ReverseShell,
        SecurityEvasion,
        DnsAnomaly
    }
    
    /// <summary>
    /// Detection tier classification
    /// </summary>
    internal enum DetectionTier
    {
        Tier1,
        Tier2
    }
    
    /// <summary>
    /// Helper class to create DictionaryEntry values
    /// </summary>
    internal class DictionaryEntryFactory<TKey, TValue> where TValue : new()
    {
        public TValue Create(TKey key)
        {
            return new TValue();
        }
    }
}
