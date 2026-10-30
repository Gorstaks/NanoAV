using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;

namespace NanoAV
{
    /// <summary>
    /// COM-visible NanoAV server class.
    /// This class can be activated via COM or rundll32.
    /// v0.0.2: Enhanced with Grok.ps1 features - Response Queue, Whitelist, Memory Cleanup
    /// </summary>
    [ComVisible(true)]
    [Guid("A0B8E5D2-4F3C-4A1B-9C8F-7E6D5A4B3C2D")]
    [ClassInterface(ClassInterfaceType.AutoDual)]
    [ProgId("NanoAV.Server")]
    public class NanoAVComServer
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
        /// COM entry point - called by rundll32 or COM activation
        /// </summary>
        public static int DllMain(IntPtr hInstance, IntPtr lpCmdLine, int nShowCmd)
        {
            StartMonitoring();
            return 1;
        }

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

            Logger.Log("=== NanoAV COM Server Started (v0.0.3) ===");
            Logger.Log("Admin: " + isAdmin);

            // Load whitelist
            WhitelistManager.Load();

            // Initialize response queue
            Logger.Log("Initializing response queue processing");

            // Initialize new v0.0.3 modules
            InitializeNewModules();

            Database.Load();

            // Start background timers for Grok.ps1 and v0.0.3 features
            StartTimers();

            Logger.Log("Performing initial scan");
            foreach (string folder in HighRiskFolders())
            {
                if (!Directory.Exists(folder)) continue;
                try
                {
                    foreach (string file in Directory.GetFiles(folder, "*", SearchOption.AllDirectories))
                        ThreatAnalysis.Analyze(file);
                }
                catch { }
            }

            if (Config.EnableRealtimeMonitor)
            {
                foreach (string folder in HighRiskFolders())
                {
                    if (!Directory.Exists(folder)) continue;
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
            catch { }

            if (Config.EnableMemoryScanning)
                MemoryScanner.Start();

            _isRunning = true;
            Logger.Log("NanoAV COM Server is running");
        }

        private static NanoThreatFox _threatFox;
        private static NanoDnsMonitor _dnsMonitor;
        private static NanoCorrelation _correlation;
        private static NanoScoring _scoring;
        private static NanoThreatIntelFeed _threatIntelFeed;

        private static void InitializeNewModules()
        {
            if (Config.EnableThreatFox)
            {
                _threatFox = new NanoThreatFox();
                _threatFox.Initialize();
                Logger.Log("ThreatFox IOC feed initialized");
            }

            if (Config.EnableDnsMonitoring)
            {
                _dnsMonitor = new NanoDnsMonitor(_threatFox, _correlation);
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
                Logger.Log("ThreatIntel Feed Blocking initialized");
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
                _procWatcher.Dispose();
                _procWatcher = null;
            }

            Logger.Log("NanoAV COM Server stopped");
        }

        private static string[] HighRiskFolders()
        {
            return new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Path.GetTempPath(),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp")
            };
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

        private static void OnProcessStart(string processName, int processId)
        {
            try
            {
                string ownerSid = Wmi.GetProcessOwnerSid(processId);
                if (Array.IndexOf(Config.AllowedSIDs, ownerSid) >= 0)
                {
                    if (FileScanner.GetSignatureStatus(processName) == FileScanner.SignatureStatus.Valid)
                        return;
                }
                ThreatAnalysis.BlockFileExecution(processName, processId, "EXE");
            }
            catch { }
        }
    }

    /// <summary>
    /// COM Server Registration/Unregistration helper.
    /// Call DllRegisterServer() from regsvr32 or install script.
    /// </summary>
    [ComVisible(false)]
    public static class ComServerRegistrar
    {
        public static void DllRegisterServer()
        {
            try
            {
                string dllPath = Process.GetCurrentProcess().MainModule.FileName;
                Directory.CreateDirectory(Config.BaseDirectory);

                // Register COM
                RegisterComServer(dllPath);
                
                // Register Run key for persistence via rundll32
                using (var runKey = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                {
                    runKey.SetValue("NanoAV", "rundll32.exe \"" + dllPath + "\",DllMain");
                }

                Logger.Log("COM Server registered");
            }
            catch (Exception ex)
            {
                Logger.Log("COM Server registration failed: " + ex.Message);
                throw;
            }
        }

        public static void DllUnregisterServer()
        {
            try
            {
                UnregisterComServer();
                UnregisterRunKey();
                Logger.Log("COM Server unregistered");
            }
            catch (Exception ex)
            {
                Logger.Log("COM Server unregistration failed: " + ex.Message);
                throw;
            }
        }

        private static void RegisterComServer(string dllPath)
        {
            string clsid = "A0B8E5D2-4F3C-4A1B-9C8F-7E6D5A4B3C2D";
            string progId = "NanoAV.Server";

            using (var clsidKey = Microsoft.Win32.Registry.ClassesRoot.CreateSubKey("CLSID\\" + clsid))
            {
                clsidKey.SetValue("", "NanoAV Lite COM Server");
                clsidKey.SetValue("AppID", clsid);

                using (var inprocKey = clsidKey.CreateSubKey("InprocServer32"))
                {
                    inprocKey.SetValue("", dllPath);
                    inprocKey.SetValue("ThreadingModel", "Apartment");
                }
            }

            using (var progIdKey = Microsoft.Win32.Registry.ClassesRoot.CreateSubKey(progId))
            {
                progIdKey.SetValue("", "NanoAV Lite COM Server");
                progIdKey.SetValue("CLSID", clsid);
                using (var curVerKey = progIdKey.CreateSubKey("CurVer"))
                {
                    curVerKey.SetValue("", progId + ".Server");
                }
            }
        }

        private static void UnregisterComServer()
        {
            try
            {
                Microsoft.Win32.Registry.ClassesRoot.DeleteSubKeyTree("CLSID\\A0B8E5D2-4F3C-4A1B-9C8F-7E6D5A4B3C2D", false);
                Microsoft.Win32.Registry.ClassesRoot.DeleteSubKeyTree("NanoAV.Server", false);
            }
            catch { }
        }

        private static void UnregisterRunKey()
        {
            try
            {
                using (var runKey = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (runKey != null) runKey.DeleteValue("NanoAV", false);
                }
            }
            catch { }
        }
    }
}
