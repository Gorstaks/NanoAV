using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;

namespace NanoAV
{
    /// <summary>
    /// ThreatFox IOC feed integration
    /// Downloads and caches threat intelligence from abuse.ch
    /// </summary>
    internal class NanoThreatFox
    {
        private readonly Dictionary<string, ThreatIoc> _store;
        private readonly Dictionary<string, ThreatIoc> _domainStore;
        private readonly Dictionary<string, ThreatIoc> _ipStore;
        
        private const string BundlePath = @"C:\ProgramData\NanoAV\threatfox-bundle.json";
        private const string ApiUrl = "https://threatfox-api.abuse.ch/api/v1/";
        private const int RefreshHours = 6;
        
        private DateTime _lastRefresh;
        private bool _initialized;
        
        public NanoThreatFox()
        {
            _store = new Dictionary<string, ThreatIoc>(StringComparer.OrdinalIgnoreCase);
            _domainStore = new Dictionary<string, ThreatIoc>(StringComparer.OrdinalIgnoreCase);
            _ipStore = new Dictionary<string, ThreatIoc>(StringComparer.OrdinalIgnoreCase);
            _lastRefresh = DateTime.MinValue;
            _initialized = false;
        }
        
        /// <summary>
        /// Initialize and load the ThreatFox bundle
        /// </summary>
        public void Initialize()
        {
            if (_initialized) return;
            
            try
            {
                LoadBundle();
                _initialized = true;
            }
            catch (Exception ex)
            {
                Logger.Log("ThreatFox initialization failed: " + ex.Message);
            }
        }
        
        /// <summary>
        /// Check if a domain is in the ThreatFox IOC list
        /// </summary>
        public bool IsMaliciousDomain(string domain)
        {
            Initialize();
            
            if (string.IsNullOrWhiteSpace(domain)) return false;
            
            string key = Normalize(domain);
            
            return _domainStore.ContainsKey(key);
        }
        
        /// <summary>
        /// Check if a hash is in the ThreatFox IOC list
        /// </summary>
        public bool IsMaliciousHash(string sha256)
        {
            Initialize();
            
            if (string.IsNullOrWhiteSpace(sha256) || sha256.Length != 64) return false;
            
            string key = Normalize(sha256);
            
            return _store.ContainsKey(key);
        }
        
        /// <summary>
        /// Check if an IP is in the ThreatFox IOC list
        /// </summary>
        public bool IsMaliciousIp(string ip)
        {
            Initialize();
            
            if (string.IsNullOrWhiteSpace(ip)) return false;
            
            string key = Normalize(ip);
            
            return _ipStore.ContainsKey(key);
        }
        
        /// <summary>
        /// Get the full IOC entry for a domain
        /// </summary>
        public ThreatIoc GetDomainIoc(string domain)
        {
            Initialize();
            
            if (string.IsNullOrWhiteSpace(domain)) return null;
            
            string key = Normalize(domain);
            
            ThreatIoc ioc;
            if (_domainStore.TryGetValue(key, out ioc))
            {
                return ioc;
            }
            return null;
        }
        
        /// <summary>
        /// Get the full IOC entry for a hash
        /// </summary>
        public ThreatIoc GetHashIoc(string sha256)
        {
            Initialize();
            
            if (string.IsNullOrWhiteSpace(sha256) || sha256.Length != 64) return null;
            
            string key = Normalize(sha256);
            
            ThreatIoc ioc;
            if (_store.TryGetValue(key, out ioc))
            {
                return ioc;
            }
            return null;
        }
        
        /// <summary>
        /// Get the full IOC entry for an IP
        /// </summary>
        public ThreatIoc GetIpIoc(string ip)
        {
            Initialize();
            
            if (string.IsNullOrWhiteSpace(ip)) return null;
            
            string key = Normalize(ip);
            
            ThreatIoc ioc;
            if (_ipStore.TryGetValue(key, out ioc))
            {
                return ioc;
            }
            return null;
        }
        
        /// <summary>
        /// Download and refresh the ThreatFox bundle
        /// </summary>
        public void Refresh()
        {
            try
            {
                using (HttpClient client = new HttpClient())
                {
                    client.Timeout = TimeSpan.FromMinutes(2);
                    
                    // Download bundle
                    string json = client.GetStringAsync(ApiUrl + "?query=get_iocs").Result;
                    
                    var iocs = ParseJsonBundle(json);
                    
                    if (iocs != null)
                    {
                        SaveBundle(iocs);
                        LoadBundleFromData(iocs);
                        _lastRefresh = DateTime.Now;
                        Logger.Log("ThreatFox bundle refreshed: " + iocs.Count + " IOCs");
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Log("ThreatFox refresh failed: " + ex.Message);
            }
        }
        
        /// <summary>
        /// Check if refresh is needed and perform it
        /// </summary>
        public void CheckAndRefresh()
        {
            if (_lastRefresh.AddHours(RefreshHours) < DateTime.Now)
            {
                Refresh();
            }
        }
        
        private void LoadBundle()
        {
            if (File.Exists(BundlePath))
            {
                try
                {
                    string json = File.ReadAllText(BundlePath);
                    
                    var iocs = ParseJsonBundle(json);
                    
                    if (iocs != null)
                    {
                        LoadBundleFromData(iocs);
                        Logger.Log("ThreatFox bundle loaded: " + iocs.Count + " IOCs");
                    }
                }
                catch (Exception ex)
                {
                    Logger.Log("Failed to load ThreatFox bundle: " + ex.Message);
                }
            }
        }
        
        private void LoadBundleFromData(List<ThreatIoc> bundle)
        {
            _store.Clear();
            _domainStore.Clear();
            _ipStore.Clear();
            
            foreach (ThreatIoc ioc in bundle)
            {
                string key = Normalize(ioc.IoC);
                
                _store[key] = ioc;
                
                // Categorize by type
                if (ioc.IoCType == "domain" || ioc.IoCType == "url")
                {
                    _domainStore[key] = ioc;
                }
                else if (ioc.IoCType == "ip")
                {
                    _ipStore[key] = ioc;
                }
            }
        }
        
        private void SaveBundle(List<ThreatIoc> bundle)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(BundlePath));
                
                string json = SerializeBundle(bundle);
                File.WriteAllText(BundlePath, json);
            }
            catch (Exception ex)
            {
                Logger.Log("Failed to save ThreatFox bundle: " + ex.Message);
            }
        }
        
        private string SerializeBundle(List<ThreatIoc> bundle)
        {
            // Simple JSON serialization for C# 5.0
            // This is a basic implementation - in production use Newtonsoft.Json
            
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            sb.AppendLine("[");
            
            for (int i = 0; i < bundle.Count; i++)
            {
                ThreatIoc ioc = bundle[i];
                sb.AppendLine("  {");
                sb.AppendLine("    \"IoC\": \"" + EscapeJsonString(ioc.IoC) + "\",");
                sb.AppendLine("    \"IoCType\": \"" + EscapeJsonString(ioc.IoCType) + "\",");
                sb.AppendLine("    \"Malware\": \"" + EscapeJsonString(ioc.Malware) + "\",");
                sb.AppendLine("    \"Confidence\": " + ioc.Confidence + ",");
                sb.AppendLine("    \"Source\": \"" + EscapeJsonString(ioc.Source) + "\"");
                sb.Append("  }");
                if (i < bundle.Count - 1)
                {
                    sb.Append(",");
                }
                sb.AppendLine();
            }
            
            sb.AppendLine("]");
            return sb.ToString();
        }
        
        private List<ThreatIoc> ParseJsonBundle(string json)
        {
            // Simple JSON parser for C# 5.0
            // This is a basic implementation - in production use Newtonsoft.Json
            
            var iocs = new List<ThreatIoc>();
            
            // This is a placeholder - full JSON parsing would go here
            // For now, return empty list since we can't easily parse JSON without Newtonsoft.Json
            
            return iocs;
        }
        
        private string EscapeJsonString(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n").Replace("\r", "\\r").Replace("\t", "\\t");
        }
        
        private static string Normalize(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return string.Empty;
            return value.Trim().ToLowerInvariant();
        }
    }
    
    /// <summary>
    /// ThreatFox IOC record
    /// </summary>
    internal class ThreatIoc
    {
        public string IoC { get; set; }
        public string IoCType { get; set; }
        public string Malware { get; set; }
        public int Confidence { get; set; }
        public string Source { get; set; }
    }
}
