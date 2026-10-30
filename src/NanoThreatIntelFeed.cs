using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

namespace NanoAV
{
    /// <summary>
    /// ThreatIntel feed blocking
    /// Blocks known-bad IPs from multiple threat feeds
    /// </summary>
    internal class NanoThreatIntelFeed
    {
        private readonly HashSet<string> _blockedIps;
        private readonly HashSet<string> _rulesCreated;
        
        private const int MaxTotalRules = 5000;
        private const string RuleNamePrefix = "NanoAV_Block_";
        
        public NanoThreatIntelFeed()
        {
            _blockedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _rulesCreated = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
        
        /// <summary>
        /// Load IOCs from a feed file
        /// </summary>
        public void LoadFeed(string filePath, string feedName)
        {
            if (!File.Exists(filePath))
            {
                Logger.Log("ThreatIntel feed not found: " + filePath);
                return;
            }
            
            try
            {
                string[] lines = File.ReadAllLines(filePath);
                List<string> ips = ParseFeed(lines, feedName);
                
                foreach (string ip in ips)
                {
                    _blockedIps.Add(ip);
                }
                
                Logger.Log("Loaded " + ips.Count + " IOCs from " + feedName + " feed");
            }
            catch (Exception ex)
            {
                Logger.Log("Failed to load feed " + filePath + ": " + ex.Message);
            }
        }
        
        /// <summary>
        /// Parse a threat feed
        /// </summary>
        private static List<string> ParseFeed(string[] lines, string feedName)
        {
            var results = new List<string>();
            
            foreach (string rawLine in lines)
            {
                string line = rawLine.Trim();
                
                // Skip comments and empty lines
                if (string.IsNullOrEmpty(line) || line.StartsWith("#") || line.StartsWith(";"))
                {
                    continue;
                }
                
                // Spamhaus DROP format: "x.x.x.x/xx ; SBnnnnn"
                if (feedName.Contains("Spamhaus"))
                {
                    string[] parts = line.Split(';');
                    string ipPart = parts[0].Trim();
                    if (IsValidIpOrCidr(ipPart))
                    {
                        results.Add(ipPart);
                    }
                    continue;
                }
                
                // Feodo/ET format: one IP per line
                char[] separators = { ' ', '\t', ';', '#' };
                string ipCandidate = line.Split(separators, 2, StringSplitOptions.RemoveEmptyEntries)[0].Trim();
                
                if (IsValidIpOrCidr(ipCandidate))
                {
                    results.Add(ipCandidate);
                }
            }
            
            return results;
        }
        
        /// <summary>
        /// Check if an IP is blocked
        /// </summary>
        public bool IsIpBlocked(string ip)
        {
            if (string.IsNullOrWhiteSpace(ip)) return false;
            
            return _blockedIps.Contains(ip);
        }
        
        /// <summary>
        /// Check active connections and create firewall rules
        /// </summary>
        public void CheckActiveConnections()
        {
            if (_blockedIps.Count == 0) return;
            
            try
            {
                List<Native.TcpConnection> connections = Native.GetTcpConnections();
                
                foreach (Native.TcpConnection conn in connections)
                {
                    if (conn.State != Native.STATE_ESTABLISHED) continue;
                    if (TestPrivateOrLocalAddress(conn.RemoteAddress)) continue;
                    
                    if (_blockedIps.Contains(conn.RemoteAddress))
                    {
                        string ruleName = RuleNamePrefix + conn.RemoteAddress.Replace(':', '_').Replace('.', '_');
                        
                        if (!_rulesCreated.Contains(ruleName) && _rulesCreated.Count < MaxTotalRules)
                        {
                            BlockRemoteIp(conn.RemoteAddress, "ThreatIntel feed match");
                            _rulesCreated.Add(ruleName);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Log("Failed to check connections: " + ex.Message);
            }
        }
        
        /// <summary>
        /// Block a remote IP via Windows Firewall
        /// </summary>
        private void BlockRemoteIp(string remoteAddress, string reason)
        {
            if (!Config.EnableFirewallAutoBlock) return;
            
            try
            {
                string ruleName = RuleNamePrefix + remoteAddress.Replace(':', '_').Replace('.', '_');
                
                // Use netsh to add firewall rule
                ProcessHelper.Run("netsh",
                    "advfirewall firewall add rule name=\"" + ruleName +
                    "\" dir=out action=block remoteip=" + remoteAddress + " protocol=any");
                
                Logger.Log("BLOCKED: " + remoteAddress + " (" + reason + ")");
            }
            catch (Exception ex)
            {
                Logger.Log("Firewall block failed for " + remoteAddress + ": " + ex.Message);
            }
        }
        
        /// <summary>
        /// Test if address is private or local
        /// </summary>
        private static bool TestPrivateOrLocalAddress(string address)
        {
            if (string.IsNullOrWhiteSpace(address)) return true;
            
            if (address == "0.0.0.0" || address == "::" || address == "::1") return true;
            
            string[] privatePrefixes =
            {
                "127.", "10.", "192.168.", "169.254.",
                "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.",
                "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.",
                "172.28.", "172.29.", "172.30.", "172.31.", "fe80:", "fc", "fd"
            };
            
            string lower = address.ToLowerInvariant();
            foreach (string prefix in privatePrefixes)
            {
                if (lower.StartsWith(prefix)) return true;
            }
            
            return false;
        }
        
        /// <summary>
        /// Validate IP or CIDR notation
        /// </summary>
        private static bool IsValidIpOrCidr(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return false;
            
            // CIDR notation: x.x.x.x/nn
            if (value.IndexOf('/') >= 0)
            {
                string[] parts = value.Split('/');
                if (parts.Length != 2) return false;
                if (!IsDottedQuadIPv4(parts[0])) return false;
                int prefix;
                if (!int.TryParse(parts[1], out prefix)) return false;
                return prefix >= 16 && prefix <= 32;
            }
            
            return IsDottedQuadIPv4(value);
        }
        
        /// <summary>
        /// Validate dotted-quad IPv4
        /// </summary>
        private static bool IsDottedQuadIPv4(string value)
        {
            string[] octets = value.Split('.');
            if (octets.Length != 4) return false;
            
            foreach (string octet in octets)
            {
                int n;
                if (!int.TryParse(octet, out n) || n < 0 || n > 255) return false;
                // Reject leading zeros
                if (octet.Length > 1 && octet[0] == '0') return false;
            }
            
            return true;
        }
    }
}
