using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace NanoAV
{
    /// <summary>
    /// Behavioral correlation engine
    /// Correlates multiple detection signals per process to detect attack chains
    /// </summary>
    internal class NanoCorrelation
    {
        private readonly ConcurrentDictionary<int, List<DetectionSignal>> _buffers;
        private readonly List<DetectionSignal> _hostWideDelivery;
        
        private const int MaxSignalsPerBuffer = 50;
        private const int CorrelationWindowSeconds = 60;
        private const int HostWideDeliveryMax = 10;
        
        private DateTime _lastPruneTime;
        
        public NanoCorrelation()
        {
            _buffers = new ConcurrentDictionary<int, List<DetectionSignal>>();
            _hostWideDelivery = new List<DetectionSignal>();
            _lastPruneTime = DateTime.Now;
        }
        
        /// <summary>
        /// Register a detection signal for correlation
        /// </summary>
        public void RegisterSignal(DetectionSignal signal)
        {
            int pid = signal.ProcessId;
            
            if (pid <= 0)
            {
                // Host-wide delivery (SYSTEM-level signals)
                lock (_hostWideDelivery)
                {
                    _hostWideDelivery.Add(signal);
                    
                    if (_hostWideDelivery.Count > HostWideDeliveryMax)
                    {
                        _hostWideDelivery.RemoveAt(0);
                    }
                    
                    EvaluateHostWideDelivery();
                }
                return;
            }
            
            // Process-specific buffering
            List<DetectionSignal> buffer;
            if (!_buffers.TryGetValue(pid, out buffer))
            {
                buffer = new List<DetectionSignal>();
                if (!_buffers.TryAdd(pid, buffer))
                {
                    // Another thread added it first
                    _buffers.TryGetValue(pid, out buffer);
                }
            }
            
            lock (buffer)
            {
                buffer.Add(signal);
                
                if (buffer.Count > MaxSignalsPerBuffer)
                {
                    buffer.RemoveAt(0);
                }
                
                // Prune old signals
                DateTime cutoff = DateTime.Now.AddSeconds(-CorrelationWindowSeconds);
                buffer.RemoveAll(s => s.Timestamp < cutoff);
            }
            
            EvaluateComposites(pid);
        }
        
        /// <summary>
        /// Evaluate composite detection patterns
        /// </summary>
        private void EvaluateComposites(int pid)
        {
            List<DetectionSignal> signals;
            if (_buffers.TryGetValue(pid, out signals))
            {
                lock (signals)
                {
                    signals = new List<DetectionSignal>(signals);
                }
            }
            else
            {
                return;
            }
            
            if (signals.Count < 2) return;
            
            HashSet<SignalType> types = new HashSet<SignalType>();
            for (int i = 0; i < signals.Count; i++)
            {
                types.Add(signals[i].SignalType);
            }
            
            int distinctRules = signals.Select(s => s.RuleName).Distinct().Count();
            
            // Check for known attack chains
            if (CheckRansomwareChain(signals, types)) return;
            if (CheckCredentialTheftChain(signals, types)) return;
            if (CheckC2BeaconChain(signals, types)) return;
            if (CheckFilelessAttackChain(signals, types)) return;
            if (CheckInjectionChain(signals, types)) return;
        }
        
        /// <summary>
        /// Evaluate host-wide delivery signals
        /// </summary>
        private void EvaluateHostWideDelivery()
        {
            if (_hostWideDelivery.Count < 2) return;
            
            // Check for network tamper patterns
            bool hasArp = _hostWideDelivery.Any(s => s.RuleName.Contains("ARP"));
            bool hasDns = _hostWideDelivery.Any(s => s.RuleName.Contains("DNS"));
            bool hasRoute = _hostWideDelivery.Any(s => s.RuleName.Contains("Route"));
            
            if (hasArp && hasDns)
            {
                Logger.Log("CORRELATION: Network Tamper - ARP + DNS");
            }
        }
        
        private bool CheckRansomwareChain(List<DetectionSignal> signals, HashSet<SignalType> types)
        {
            // Mass encryption chain: multiple distinct encryption indicators
            int ransomwareSignals = signals.Count(s => s.SignalType == SignalType.Ransomware);
            int distinctRansomwareRules = signals.Where(s => s.SignalType == SignalType.Ransomware).Select(s => s.RuleName).Distinct().Count();
            
            if (ransomwareSignals >= 2 && distinctRansomwareRules >= 2)
            {
                double confidence = 0.99;
                string evidence = "Multiple distinct mass-encryption indicators";
                string reasoning = "Shadow copy destruction, backup deletion, or mass file encryption confirmed";
                
                EmitComposite("Active Mass-Encryption Chain", confidence, evidence, reasoning);
                return true;
            }
            
            return false;
        }
        
        private bool CheckCredentialTheftChain(List<DetectionSignal> signals, HashSet<SignalType> types)
        {
            bool hasCredentialAccess = types.Contains(SignalType.CredentialTheft);
            bool hasNetworkC2 = types.Contains(SignalType.NetworkC2);
            
            if (hasCredentialAccess && hasNetworkC2)
            {
                double confidence = 0.96;
                string evidence = "Credential access combined with network exfiltration";
                string reasoning = "Credential material was accessed and exfiltration was observed";
                
                EmitComposite("Credential Dump + Exfiltration", confidence, evidence, reasoning);
                return true;
            }
            
            return false;
        }
        
        private bool CheckC2BeaconChain(List<DetectionSignal> signals, HashSet<SignalType> types)
        {
            bool hasUnsigned = signals.Any(s => s.RuleName.Contains("Unsigned") || s.RuleName.Contains("Suspicious Path"));
            bool hasBeaconing = signals.Any(s => s.RuleName.Contains("Beacon") || s.RuleName.Contains("Beaconing"));
            bool hasNetworkC2 = types.Contains(SignalType.NetworkC2);
            
            if (hasUnsigned && hasBeaconing)
            {
                double confidence = 0.88;
                string evidence = "Unsigned process exhibiting periodic beaconing pattern";
                string reasoning = "Regular-interval callbacks characteristic of C2 beaconing";
                
                EmitComposite("Confirmed C2 Beacon", confidence, evidence, reasoning);
                return true;
            }
            
            if (hasUnsigned && hasNetworkC2)
            {
                double confidence = 0.93;
                string evidence = "Unsigned or staged binary established C2 communication";
                string reasoning = "Binary from untrusted path initiated command-and-control";
                
                EmitComposite("Dropped Payload Active", confidence, evidence, reasoning);
                return true;
            }
            
            return false;
        }
        
        private bool CheckFilelessAttackChain(List<DetectionSignal> signals, HashSet<SignalType> types)
        {
            bool hasEvasion = signals.Any(s => s.SignalType == SignalType.SecurityEvasion);
            bool hasC2 = types.Contains(SignalType.NetworkC2);
            bool hasReverseShell = types.Contains(SignalType.ReverseShell);
            
            if (hasEvasion && hasC2)
            {
                double confidence = 0.95;
                string evidence = "Security evasion combined with C2 activity";
                string reasoning = "Process disabled security telemetry then established external communication";
                
                EmitComposite("Fileless Attack Chain", confidence, evidence, reasoning);
                return true;
            }
            
            if (hasEvasion && hasReverseShell)
            {
                double confidence = 0.92;
                string evidence = "Security evasion combined with reverse shell";
                string reasoning = "Process disabled security telemetry then established reverse shell";
                
                EmitComposite("Fileless Attack Chain", confidence, evidence, reasoning);
                return true;
            }
            
            return false;
        }
        
        private bool CheckInjectionChain(List<DetectionSignal> signals, HashSet<SignalType> types)
        {
            bool hasInjection = types.Contains(SignalType.ProcessInjection);
            bool hasC2 = types.Contains(SignalType.NetworkC2);
            bool hasReverseShell = types.Contains(SignalType.ReverseShell);
            
            if (hasInjection && hasC2)
            {
                double confidence = 0.98;
                string evidence = "Process injection followed by C2 communication";
                string reasoning = "Code was injected and C2 communication was established";
                
                EmitComposite("Injected C2 Beacon", confidence, evidence, reasoning);
                return true;
            }
            
            if (hasInjection && (hasC2 || hasReverseShell))
            {
                double confidence = 0.96;
                string evidence = "Memory anomaly combined with network callback";
                string reasoning = "Process exhibits in-memory code execution with network communication";
                
                EmitComposite("In-Memory Implant Active", confidence, evidence, reasoning);
                return true;
            }
            
            return false;
        }
        
        private void EmitComposite(string name, double confidence, string evidence, string reasoning)
        {
            Logger.Log("CORRELATION: " + name);
            Logger.Log("  Confidence: " + confidence);
            Logger.Log("  Evidence: " + evidence);
            Logger.Log("  Reasoning: " + reasoning);
            
            // Emit composite detection
            Alerts.Send("CRITICAL", name, evidence);
        }
        
        /// <summary>
        /// Clean up stale buffers
        /// </summary>
        public void PruneStaleBuffers()
        {
            DateTime cutoff = DateTime.Now.AddSeconds(-CorrelationWindowSeconds);
            
            foreach (int pid in _buffers.Keys.ToList())
            {
                List<DetectionSignal> buffer;
                if (_buffers.TryGetValue(pid, out buffer))
                {
                    lock (buffer)
                    {
                        int removed = buffer.RemoveAll(s => s.Timestamp < cutoff);
                        if (removed > 0 && buffer.Count == 0)
                        {
                            List<DetectionSignal> removedBuffer;
                            _buffers.TryRemove(pid, out removedBuffer);
                        }
                    }
                }
            }
            
            // Prune host-wide delivery
            lock (_hostWideDelivery)
            {
                int hostRemoved = _hostWideDelivery.RemoveAll(s => s.Timestamp < cutoff);
                if (hostRemoved > 0 && _hostWideDelivery.Count == 0)
                {
                    _hostWideDelivery.Clear();
                }
            }
            
            _lastPruneTime = DateTime.Now;
        }
        
        /// <summary>
        /// Get the number of signals for a process
        /// </summary>
        public int GetSignalCount(int pid)
        {
            List<DetectionSignal> buffer;
            if (_buffers.TryGetValue(pid, out buffer))
            {
                lock (buffer)
                {
                    return buffer.Count;
                }
            }
            return 0;
        }
    }
}
