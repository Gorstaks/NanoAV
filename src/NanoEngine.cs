using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Security.Principal;
using System.Threading;

namespace NanoAV
{
    /// <summary>
    /// The monitoring engine. Started by NanoService (SYSTEM service). No COM, no DLL.
    /// </summary>
    internal static class Engine
    {
        private static readonly List<FileSystemWatcher> Watchers = new List<FileSystemWatcher>();
        private static ManagementEventWatcher _procWatcher;
        private static Timer _responseQueueTimer;
        private static Timer _memoryCleanupTimer;
        private static Timer _behaviorScanTimer;
        private static Timer _rootkitScanTimer;
        private static Timer _browserMonitorTimer;
        private static Timer _threatIntelFeedTimer;
        private static bool _isRunning = false;

        /// <summary>
        /// Start the NanoAV monitoring
        /// </summary>
        public static void Start()
        {
            if (!_isRunning)
            {
                StartMonitoring();
            }
        }

        /// <summary>
        /// Stop the NanoAV monitoring
        /// </summary>
        public static void Stop()
        {
            Cleanup();
            _isRunning = false;
        }

        /// <summary>
        /// Status check
        /// </summary>
        public static bool IsRunning()
        {
            return _isRunning;
        }

        private static void StartMonitoring()
        {
            if (_isRunning) return;

            foreach (string dir in new[] { Config.BaseDirectory, Config.QuarantineDirectory,
                         Config.BackupDirectory, Config.RulesDirectory })
            {
                try { Directory.CreateDirectory(dir); } catch { }
            }

            bool isAdmin = IsAdministrator();
            C2Engine.IsAdmin = isAdmin;

            try { if (File.Exists(Config.OwnPidFile)) File.Delete(Config.OwnPidFile); } catch { }
            PidRegistry.RegisterSelf();

            Logger.Log("=== NanoAV Engine Started (v0.0.4) ===");
            Logger.Log("Admin: " + isAdmin);
            if (Config.Audit)
                Logger.Log("AUDIT MODE: detections are logged only. Nothing is killed, quarantined, deleted or blocked.");

            // Load whitelist
            WhitelistManager.Load();

            // Initialize response queue
            Logger.Log("Initializing response queue processing");

            // Initialize new v0.0.3 modules
            InitializeNewModules();

            Database.Load();

            // Start background timers for Grok.ps1 and v0.0.3 features
            StartTimers();

            List<string> folders = HighRiskFolders();

            Logger.Log("Performing initial scan");
            foreach (string folder in folders)
            {
                try
                {
                    foreach (string file in Directory.GetFiles(folder, "*", SearchOption.AllDirectories))
                        ThreatAnalysis.Analyze(file);
                }
                catch { }
            }

            if (Config.EnableRealtimeMonitor)
            {
                foreach (string folder in folders)
                {
                    try
                    {
                        var watcher = new FileSystemWatcher(folder, "*.*")
                        {
                            IncludeSubdirectories = true,
                            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite
                        };
                        watcher.Created += OnFileCreated;
                        watcher.EnableRaisingEvents = true;
                        Watchers.Add(watcher);
                    }
                    catch { }
                }
            }

            try
            {
                _procWatcher = Wmi.WatchProcessStart(OnProcessStart);
            }
            catch (Exception ex)
            {
                Logger.Log("Process start watcher unavailable: " + ex.Message);
            }

            if (Config.EnableMemoryScanning)
                MemoryScanner.Start();

            _isRunning = true;
            Logger.Log("NanoAV Engine is running (watching " + Watchers.Count + " folders)");
        }

        private static NanoDnsMonitor _dnsMonitor;
        private static NanoCorrelation _correlation;
        private static NanoScoring _scoring;
        private static NanoThreatIntelFeed _threatIntelFeed;

        private static void InitializeNewModules()
        {
            if (Config.EnableDnsMonitoring)
            {
                _dnsMonitor = new NanoDnsMonitor(_correlation);
                _dnsMonitor.Start();
                Logger.Log("DNS Monitor started");
            }

            if (Config.EnableCorrelation)
            {
                _correlation = new NanoCorrelation();
                Logger.Log("Behavioral Correlation Engine initialized");
            }

            if (Config.EnableScoring)
            {
                _scoring = new NanoScoring();
                Logger.Log("Scoring Engine initialized");
            }

            if (Config.EnableThreatIntelFeed)
            {
                _threatIntelFeed = new NanoThreatIntelFeed();
                Logger.Log("ThreatIntel Feed Blocking initialized (Feodo Tracker, checked every 60 s)");
            }
        }

        private static void StartTimers()
        {
            // Response queue processing every 5 seconds
            _responseQueueTimer = new Timer(OnResponseQueueTick, null, 0, Config.ResponseQueueInterval * 1000);
            
            // Memory cleanup every 2 minutes
            _memoryCleanupTimer = new Timer(OnMemoryCleanupTick, null, 120000, 120000);
            
            // Behavior scan every 30 seconds
            _behaviorScanTimer = new Timer(OnBehaviorScanTick, null, 30000, 30000);
            
            // Rootkit scan every 20 seconds
            _rootkitScanTimer = new Timer(OnRootkitScanTick, null, Config.RootkitPollSeconds * 1000, Config.RootkitPollSeconds * 1000);
            
            // Browser monitoring every 10 seconds
            _browserMonitorTimer = new Timer(OnBrowserMonitorTick, null, 10000, 10000);
            
            // ThreatIntel feed checking every 60 seconds
            if (Config.EnableThreatIntelFeed)
            {
                _threatIntelFeedTimer = new Timer(OnThreatIntelFeedTick, null, 60000, 60000);
            }
        }

        private static void OnResponseQueueTick(object state)
        {
            try
            {
                ResponseQueue.ProcessAll();
            }
            catch (Exception ex)
            {
                Logger.Log(string.Format("Response queue processing error: {0}", ex.Message));
            }
        }

        private static void OnMemoryCleanupTick(object state)
        {
            try
            {
                Behavior.CleanupMemory();
            }
            catch (Exception ex)
            {
                Logger.Log(string.Format("Memory cleanup error: {0}", ex.Message));
            }
        }

        private static void OnBehaviorScanTick(object state)
        {
            try
            {
                // Check for fileless indicators
                var fileless = Behavior.FindFilelessIndicators();
                foreach (var detection in fileless)
                {
                    Logger.Log(string.Format("Behavior Scan: {0}", detection));
                    ResponseQueue.Enqueue("FilelessMalware", detection, "High", 
                        new Dictionary<string, string> { { "Reason", "Encoded PowerShell detected" } });
                }

                // Check for persistence mechanisms
                var persistence = Behavior.FindPersistenceMechanisms();
                foreach (var item in persistence)
                {
                    Logger.Log(string.Format("Persistence detected: {0}", item));
                }
            }
            catch (Exception ex)
            {
                Logger.Log(string.Format("Behavior scan error: {0}", ex.Message));
            }
        }

        private static void OnRootkitScanTick(object state)
        {
            try
            {
                if (!Config.EnableRootkitDetection) return;
                
                var processes = Process.GetProcesses();
                foreach (var proc in processes)
                {
                    try
                    {
                        string procName = proc.ProcessName.ToLowerInvariant();
                        if (Array.IndexOf(Config.RootkitWhitelist, procName) >= 0) continue;

                        // Check for suspicious modules
                        if (proc.Modules.Count > 20)
                        {
                            int suspiciousModuleCount = 0;
                            foreach (ProcessModule module in proc.Modules)
                            {
                                try
                                {
                                    string modPath = module.FileName.ToLowerInvariant();
                                    if (!modPath.Contains(@"\windows\") && !modPath.Contains(@"\system32\") && 
                                        !modPath.Contains(@"\syswow64\"))
                                    {
                                        suspiciousModuleCount++;
                                    }
                                }
                                catch { }
                            }
                            
                            if (suspiciousModuleCount > 10)
                            {
                                Logger.Log(string.Format("ROOTKIT SUSPECT: {0} (PID: {1}) - {2} non-system modules", proc.ProcessName, proc.Id, suspiciousModuleCount));
                                ResponseQueue.Enqueue("Rootkit", proc.ProcessName, "Critical",
                                    new Dictionary<string, string> { 
                                        { "Reason", "High module count" },
                                        { "PID", proc.Id.ToString() },
                                        { "ModuleCount", suspiciousModuleCount.ToString() }
                                    });
                            }
                        }

                        // Check for process hollowing
                        if (Behavior.TestProcessHollowing(proc))
                        {
                            Logger.Log(string.Format("ROOTKIT: Process hollowing detected - {0} (PID: {1})", proc.ProcessName, proc.Id));
                            ResponseQueue.Enqueue("ProcessHollowing", proc.ProcessName, "Critical",
                                new Dictionary<string, string> { 
                                    { "Reason", "Process hollowing signature" },
                                    { "PID", proc.Id.ToString() }
                                });
                        }
                    }
                    catch { }
                    finally
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Log(string.Format("Rootkit scan error: {0}", ex.Message));
            }
        }

        private static void OnBrowserMonitorTick(object state)
        {
            try
            {
                if (!Config.EnableBrowserMonitoring) return;
                
                var browserNames = new[] { "chrome", "msedge", "firefox", "opera", "brave", "vivaldi", 
                    "iexplore", "waterfox", "palemoon", "seamonkey", "librewolf", "tor", "chromium", "maxthon", "yandex", "avastbrowser" };
                
                foreach (var browser in browserNames)
                {
                    try
                    {
                        var processes = Process.GetProcessesByName(browser);
                        foreach (var proc in processes)
                        {
                            try
                            {
                                // Check for credential access in browser processes
                                string cmdLine = Wmi.GetCommandLine(proc.Id);
                                if (!string.IsNullOrEmpty(cmdLine) && 
                                    (cmdLine.Contains("-password-store") || cmdLine.Contains("-sync-password-store")))
                                {
                                    Logger.Log(string.Format("Browser credentials access: {0} (PID: {1})", browser, proc.Id));
                                }
                            }
                            catch { }
                            finally
                            {
                                try { proc.Dispose(); } catch { }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch (Exception ex)
            {
                Logger.Log(string.Format("Browser monitor error: {0}", ex.Message));
            }
        }

        private static void OnThreatIntelFeedTick(object state)
        {
            try
            {
                if (_threatIntelFeed != null)
                {
                    _threatIntelFeed.CheckActiveConnections();
                }
            }
            catch (Exception ex)
            {
                Logger.Log(string.Format("ThreatIntel feed error: {0}", ex.Message));
            }
        }

        private static void Cleanup()
        {
            if (_responseQueueTimer != null) { try { _responseQueueTimer.Dispose(); } catch { } }
            if (_memoryCleanupTimer != null) { try { _memoryCleanupTimer.Dispose(); } catch { } }
            if (_behaviorScanTimer != null) { try { _behaviorScanTimer.Dispose(); } catch { } }
            if (_rootkitScanTimer != null) { try { _rootkitScanTimer.Dispose(); } catch { } }
            if (_browserMonitorTimer != null) { try { _browserMonitorTimer.Dispose(); } catch { } }
            if (_threatIntelFeedTimer != null) { try { _threatIntelFeedTimer.Dispose(); } catch { } }

            // Stop new v0.0.3 modules
            if (_dnsMonitor != null) { _dnsMonitor.Stop(); _dnsMonitor = null; }

            foreach (var watcher in Watchers)
            {
                try { watcher.Dispose(); } catch { }
            }
            Watchers.Clear();

            if (_procWatcher != null)
            {
                try { _procWatcher.Dispose(); } catch { }
                _procWatcher = null;
            }

            Logger.Log("NanoAV Engine stopped");
        }

        /// <summary>
        /// The service runs as SYSTEM, so the per-user folder APIs would point at the SYSTEM profile.
        /// Enumerate every profile under the Users folder instead.
        /// </summary>
        private static List<string> HighRiskFolders()
        {
            var result = new List<string>();
            try
            {
                string usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory), "Users");
                foreach (string profile in Directory.GetDirectories(usersRoot))
                {
                    string name = Path.GetFileName(profile);
                    if (string.Equals(name, "All Users", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(name, "Default User", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase))
                        continue;

                    foreach (string sub in new[] { "Downloads", "Desktop", @"AppData\Roaming", @"AppData\Local\Temp" })
                    {
                        string folder = Path.Combine(profile, sub);
                        if (Directory.Exists(folder)) result.Add(folder);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Log("Could not enumerate user profiles: " + ex.Message);
            }

            string winTemp = Path.Combine(Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows", "Temp");
            if (Directory.Exists(winTemp)) result.Add(winTemp);

            return result;
        }

        private static bool IsAdministrator()
        {
            try
            {
                var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        private static void OnFileCreated(object sender, FileSystemEventArgs e)
        {
            try
            {
                string ext = Path.GetExtension(e.FullPath).ToLowerInvariant();
                if (Config.MonitoredExtensions.Contains(ext))
                {
                    Thread.Sleep(800);
                    ThreatAnalysis.Analyze(e.FullPath);
                }
            }
            catch { }
        }

        /// <summary>
        /// A process started. Only images in user-writable risky locations are examined, and they go through the
        /// same hash and reputation checks as any new file. Known malware is quarantined, and quarantine stops the
        /// process that is running from it. Everything else is left alone.
        /// (0.0.3 passed every process not owned by Local/Network Service to BlockFileExecution, which kills it.)
        /// </summary>
        private static void OnProcessStart(string processName, int processId)
        {
            try
            {
                if (PidRegistry.GetOwnPidSet().Contains(processId)) return;

                string path = null;
                try
                {
                    using (Process p = Process.GetProcessById(processId))
                        path = p.MainModule.FileName;
                }
                catch { }
                if (string.IsNullOrEmpty(path)) return;

                string lower = path.ToLowerInvariant();
                bool risky = false;
                foreach (string r in Config.RiskyPaths)
                {
                    if (lower.Contains(r)) { risky = true; break; }
                }
                if (!risky) return;

                ThreatAnalysis.Analyze(path);
            }
            catch { }
        }
    }
}
