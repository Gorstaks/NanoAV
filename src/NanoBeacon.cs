using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;

namespace NanoAV
{
    /// <summary>
    /// Enhanced beacon detection with statistical analysis
    /// Tracks connection timing to detect C2 beacon patterns
    /// </summary>
    internal class NanoBeacon
    {
        private readonly Dictionary<string, List<DateTime>> _beaconHistory;
        
        private const int MinSamples = 4;
        private const double MaxJitterRatio = 0.25;
        private const int MinIntervalSec = 5;
        private const int MaxIntervalSec = 1800;
        
        public NanoBeacon()
        {
            _beaconHistory = new Dictionary<string, List<DateTime>>();
        }
        
        /// <summary>
        /// Record a connection for beacon analysis
        /// </summary>
        public void RecordConnection(int pid, string remoteAddress, int remotePort)
        {
            string key = pid + "|" + remoteAddress + "|" + remotePort;
            
            List<DateTime> timestamps;
            if (!_beaconHistory.TryGetValue(key, out timestamps))
            {
                timestamps = new List<DateTime>();
                _beaconHistory[key] = timestamps;
            }
            
            timestamps.Add(DateTime.Now);
            
            // Keep only recent timestamps (max 50)
            while (timestamps.Count > 50)
            {
                timestamps.RemoveAt(0);
            }
        }
        
        /// <summary>
        /// Check if a process shows beacon behavior
        /// </summary>
        public BeaconVerdict CheckBeacon(int pid, string remoteAddress, int remotePort)
        {
            string key = pid + "|" + remoteAddress + "|" + remotePort;
            
            List<DateTime> timestamps;
            if (!_beaconHistory.TryGetValue(key, out timestamps))
            {
                return null;
            }
            
            if (timestamps.Count < MinSamples)
            {
                return null;
            }
            
            // Calculate intervals
            List<double> intervals = new List<double>();
            for (int i = 1; i < timestamps.Count; i++)
            {
                double interval = (timestamps[i] - timestamps[i - 1]).TotalSeconds;
                intervals.Add(interval);
            }
            
            if (intervals.Count < 2)
            {
                return null;
            }
            
            // Calculate statistics
            double sum = intervals.Sum();
            double mean = sum / intervals.Count;
            
            // Check interval range
            if (mean < MinIntervalSec || mean > MaxIntervalSec)
            {
                return null;
            }
            
            // Calculate standard deviation and jitter ratio
            double varianceSum = 0;
            foreach (double interval in intervals)
            {
                varianceSum += Math.Pow(interval - mean, 2);
            }
            
            double variance = varianceSum / intervals.Count;
            double stdDev = Math.Sqrt(variance);
            
            double jitterRatio = mean > 0 ? stdDev / mean : double.MaxValue;
            
            // Check if jitter ratio indicates beacon pattern
            if (jitterRatio < MaxJitterRatio)
            {
                return new BeaconVerdict
                {
                    IsBeacon = true,
                    MeanInterval = Math.Round(mean, 1),
                    Jitter = Math.Round(stdDev, 1),
                    Samples = timestamps.Count
                };
            }
            
            return null;
        }
        
        /// <summary>
        /// Clear beacon history for a process
        /// </summary>
        public void ClearProcess(int pid)
        {
            List<string> keysToRemove = _beaconHistory.Keys.Where(k => k.StartsWith(pid + "|")).ToList();
            
            foreach (string key in keysToRemove)
            {
                _beaconHistory.Remove(key);
            }
        }
        
        /// <summary>
        /// Clear all beacon history
        /// </summary>
        public void ClearAll()
        {
            _beaconHistory.Clear();
        }
    }
    
    /// <summary>
    /// Beacon verdict
    /// </summary>
    internal class BeaconVerdict
    {
        public bool IsBeacon { get; set; }
        public double MeanInterval { get; set; }
        public double Jitter { get; set; }
        public int Samples { get; set; }
    }
}
