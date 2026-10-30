using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace NanoAV
{
    /// <summary>
    /// Multi-signal scoring engine
    /// Calculates weighted threat scores based on correlations and context
    /// </summary>
    internal class NanoScoring
    {
        private readonly ConcurrentDictionary<int, ProcessScoreState> _processStates;
        
        private const int MaxBaselineReduction = 20;
        private const int CorroborationBoostPerCategory = 15;
        private const int Tier1Bonus = 10;
        private const int AttackOnUserBoost = 100;
        private const int BaseScoreMultiplier = 100;
        
        public NanoScoring()
        {
            _processStates = new ConcurrentDictionary<int, ProcessScoreState>();
        }
        
        /// <summary>
        /// Calculate the threat score for a detection signal
        /// </summary>
        public int Score(DetectionSignal signal)
        {
            int baseScore = (int)(signal.Confidence * BaseScoreMultiplier);
            
            List<ScoreAdjustment> adjustments = new List<ScoreAdjustment>();
            
            // Attack-on-user boost: double the confidence score adjustment
            if (IsAttackOnUser(signal))
            {
                int boost = baseScore;
                adjustments.Add(new ScoreAdjustment("Attack-on-user", boost, "Double confidence weighting for user-targeting attack"));
                baseScore += boost;
            }
            
            // Corroboration boost: +15 per additional category on this process
            int corroborating = GetCorroboratingCategoryCount(signal.ProcessId, GetCategory(signal));
            if (corroborating > 0)
            {
                int boost = corroborating * CorroborationBoostPerCategory;
                adjustments.Add(new ScoreAdjustment("Corroboration", boost, corroborating + " other categories"));
                baseScore += boost;
            }
            
            // Tier1 bonus
            if (signal.Tier == DetectionTier.Tier1)
            {
                adjustments.Add(new ScoreAdjustment("Tier1", Tier1Bonus, "High-fidelity behavioral detection"));
                baseScore += Tier1Bonus;
            }
            
            // Allowlist reduction
            int allowlistReduction = GetAllowlistReduction(signal);
            if (allowlistReduction > 0)
            {
                adjustments.Add(new ScoreAdjustment("Allowlist", -allowlistReduction, "Trust reduction from allowlist"));
                baseScore -= allowlistReduction;
            }
            
            // Baseline reduction (capped at -20 total)
            int baselineReduction = GetBaselineReduction(signal);
            if (baselineReduction > 0)
            {
                adjustments.Add(new ScoreAdjustment("Baseline", -baselineReduction, "Established process baseline"));
                baseScore -= baselineReduction;
            }
            
            // Update process state
            UpdateProcessState(signal);
            
            return Math.Max(0, baseScore);
        }
        
        /// <summary>
        /// Determine the verdict based on score
        /// </summary>
        public Verdict DetermineVerdict(int score)
        {
            if (score >= 120) return Verdict.Critical;
            if (score >= 80) return Verdict.Malicious;
            if (score >= 50) return Verdict.Suspicious;
            if (score >= 25) return Verdict.Low;
            return Verdict.Clean;
        }
        
        /// <summary>
        /// Get the threat profile for a process
        /// </summary>
        public ProcessThreatProfile GetProfile(int pid)
        {
            ProcessScoreState state;
            if (_processStates.TryGetValue(pid, out state))
            {
                return new ProcessThreatProfile
                {
                    ProcessId = pid,
                    DetectedCategories = state.DetectedCategories.ToList(),
                    MaxConfidence = state.MaxConfidence,
                    DetectionCount = state.DetectionCount
                };
            }
            return null;
        }
        
        /// <summary>
        /// Get the number of corroborating categories for a process
        /// </summary>
        public int GetCorroboratingCategoryCount(int pid, DetectionCategory currentCategory)
        {
            ProcessScoreState state;
            if (_processStates.TryGetValue(pid, out state))
            {
                int count = 0;
                foreach (DetectionCategory c in state.DetectedCategories)
                {
                    if (c != currentCategory)
                    {
                        count++;
                    }
                }
                return count;
            }
            return 0;
        }
        
        private int GetAllowlistReduction(DetectionSignal signal)
        {
            // Check if process is in allowlist
            if (Config.ProtectedProcesses.Contains(signal.ProcessName))
            {
                return 20;
            }
            
            // Check if remote address is trusted
            string remoteAddr;
            if (signal.Metadata.TryGetValue("RemoteAddress", out remoteAddr))
            {
                if (remoteAddr.StartsWith("127.") || remoteAddr.StartsWith("10.") ||
                    remoteAddr.StartsWith("192.168.") || remoteAddr.StartsWith("172.16.") ||
                    remoteAddr.StartsWith("172.17.") || remoteAddr.StartsWith("172.18.") ||
                    remoteAddr.StartsWith("172.19.") || remoteAddr.StartsWith("172.2") ||
                    remoteAddr.StartsWith("172.30.") || remoteAddr.StartsWith("172.31."))
                {
                    return 5;
                }
            }
            
            return 0;
        }
        
        private int GetBaselineReduction(DetectionSignal signal)
        {
            int totalReduction = 0;
            
            // Established process reduction (max 10)
            if (IsEstablishedProcess(signal.ProcessName))
            {
                totalReduction = Math.Min(10, MaxBaselineReduction);
            }
            
            // Network destination reduction (max 5)
            string remoteAddr;
            string portStr;
            if (signal.Metadata.TryGetValue("RemoteAddress", out remoteAddr) &&
                signal.Metadata.TryGetValue("RemotePort", out portStr))
            {
                int port;
                if (int.TryParse(portStr, out port))
                {
                    if (IsKnownNetworkDestination(signal.ProcessName, remoteAddr, port))
                    {
                        totalReduction = Math.Min(totalReduction + 5, MaxBaselineReduction);
                    }
                }
            }
            
            return totalReduction;
        }
        
        private bool IsEstablishedProcess(string processName)
        {
            // Check if process has been seen multiple times
            foreach (int pid in _processStates.Keys)
            {
                ProcessScoreState state;
                if (_processStates.TryGetValue(pid, out state))
                {
                    // Simplified: check if process name appears in any state
                    // In full implementation, you'd track process names
                }
            }
            return false;
        }
        
        private bool IsKnownNetworkDestination(string processName, string remoteAddr, int port)
        {
            // Check if this is a known legitimate destination
            // In full implementation, this would check a baseline of known destinations
            return false;
        }
        
        private void UpdateProcessState(DetectionSignal signal)
        {
            ProcessScoreState newState = new ProcessScoreState
            {
                ProcessId = signal.ProcessId,
                DetectedCategories = new HashSet<DetectionCategory>(),
                MaxConfidence = signal.Confidence,
                DetectionCount = 1
            };
            newState.DetectedCategories.Add(GetCategory(signal));
            
            ProcessScoreState oldState;
            if (_processStates.TryGetValue(signal.ProcessId, out oldState))
            {
                oldState.DetectedCategories.Add(GetCategory(signal));
                oldState.MaxConfidence = Math.Max(oldState.MaxConfidence, signal.Confidence);
                oldState.DetectionCount++;
                oldState.LastSeen = DateTime.Now;
            }
            else
            {
                newState.FirstSeen = DateTime.Now;
                newState.LastSeen = DateTime.Now;
                _processStates.TryAdd(signal.ProcessId, newState);
            }
            
            CleanupOldStates();
        }
        
        private void CleanupOldStates()
        {
            DateTime cutoff = DateTime.Now.AddMinutes(-30);
            
            foreach (int pid in _processStates.Keys.ToList())
            {
                ProcessScoreState state;
                if (_processStates.TryGetValue(pid, out state) && state.LastSeen < cutoff)
                {
                    ProcessScoreState removed;
                    _processStates.TryRemove(pid, out removed);
                }
            }
        }
        
        private DetectionCategory GetCategory(DetectionSignal signal)
        {
            string ruleName = (signal.RuleName ?? "").ToLowerInvariant();
            
            if (ruleName.Contains("beacon") || ruleName.Contains("callback")) return DetectionCategory.C2Beaconing;
            if (ruleName.Contains("lsass") || ruleName.Contains("credential") || ruleName.Contains("credtool")) return DetectionCategory.CredentialDump;
            if (ruleName.Contains("reverse shell") || ruleName.Contains("reverseshell")) return DetectionCategory.ReverseShell;
            if (ruleName.Contains("injection") || ruleName.Contains("hollowing")) return DetectionCategory.ProcessInjection;
            if (ruleName.Contains("ransomware") || ruleName.Contains("shadow copy")) return DetectionCategory.Ransomware;
            if (ruleName.Contains("evasion") || ruleName.Contains("tampering") || ruleName.Contains("amsi")) return DetectionCategory.SecurityEvasion;
            if (ruleName.Contains("unsigned")) return DetectionCategory.UnsignedBinary;
            if (ruleName.Contains("entropy") || ruleName.Contains("dga")) return DetectionCategory.HighEntropy;
            if (ruleName.Contains("dns") || ruleName.Contains("dga")) return DetectionCategory.DnsAnomaly;
            if (ruleName.Contains("correlation") || ruleName.Contains("composite")) return DetectionCategory.C2Beaconing;
            
            return DetectionCategory.Unknown;
        }
        
        private bool IsAttackOnUser(DetectionSignal signal)
        {
            DetectionCategory category = GetCategory(signal);
            return category == DetectionCategory.AttackOnUser;
        }
    }
    
    /// <summary>
    /// Process score state
    /// </summary>
    internal class ProcessScoreState
    {
        public int ProcessId { get; set; }
        public HashSet<DetectionCategory> DetectedCategories { get; set; }
        public double MaxConfidence { get; set; }
        public int DetectionCount { get; set; }
        public DateTime FirstSeen { get; set; }
        public DateTime LastSeen { get; set; }
        
        public ProcessScoreState()
        {
            DetectedCategories = new HashSet<DetectionCategory>();
            FirstSeen = DateTime.Now;
            LastSeen = DateTime.Now;
        }
    }
    
    /// <summary>
    /// Process threat profile
    /// </summary>
    internal class ProcessThreatProfile
    {
        public int ProcessId { get; set; }
        public List<DetectionCategory> DetectedCategories { get; set; }
        public double MaxConfidence { get; set; }
        public int DetectionCount { get; set; }
        
        public ProcessThreatProfile()
        {
            DetectedCategories = new List<DetectionCategory>();
        }
    }
    
    /// <summary>
    /// Detection category
    /// </summary>
    internal enum DetectionCategory
    {
        Unknown,
        CredentialDump,
        ReverseShell,
        ProcessInjection,
        Ransomware,
        SecurityEvasion,
        C2Beaconing,
        Persistence,
        PrivilegeEscalation,
        UnsignedBinary,
        HighEntropy,
        CampaignIoC,
        AttackOnUser,
        AntiTamper,
        NetworkAnomaly,
        DataExfiltration,
        DnsAnomaly,
        LateralMovement
    }
    
    /// <summary>
    /// Verdict based on score
    /// </summary>
    internal enum Verdict
    {
        Clean,
        Low,
        Suspicious,
        Malicious,
        Critical
    }
    
    /// <summary>
    /// Score adjustment
    /// </summary>
    internal class ScoreAdjustment
    {
        private readonly string _reason;
        private readonly int _value;
        private readonly string _description;
        
        public ScoreAdjustment(string reason, int value, string description)
        {
            _reason = reason;
            _value = value;
            _description = description;
        }
        
        public string Reason
        {
            get { return _reason; }
        }
        
        public int Value
        {
            get { return _value; }
        }
        
        public string Description
        {
            get { return _description; }
        }
        
        public override string ToString()
        {
            string sign = Value > 0 ? "+" : "";
            return Reason + ": " + sign + Value + " (" + Description + ")";
        }
    }
}
