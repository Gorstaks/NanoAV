using System;
using System.Diagnostics;
using System.Reflection;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace NanoAV
{
    internal static class Program
    {
        private const string Title = "NanoAV";

        [STAThread]
        private static int Main(string[] args)
        {
            bool audit = Has(args, "audit");
            bool quiet = Has(args, "quiet");
            bool hosted = Has(args, "hosted");
            string cmd = "install";
            foreach (string a in args)
            {
                string s = a.Trim('-', '/').ToLowerInvariant();
                if (s == "audit" || s == "quiet" || s == "hosted") continue;
                cmd = s;
                break;
            }

            try
            {
                switch (cmd)
                {
                    case "install":
                        if (!IsAdmin()) return Elevate(args);
                        if (hosted)
                        {
                            // Sentinel runs the engine as its child ("host"); no NanoAV service of its own.
                            Installer.InstallHosted();
                            return 0;
                        }
                        Installer.Install(audit);
                        Say(quiet, audit
                            ? "NanoAV is installed and running in audit mode.\n\nIt logs what it would do and takes no action. Read the log for a few days, then run NanoAV.exe again without --audit.\n\nLog: " + Config.LogFile
                            : "NanoAV is installed and running.\n\nIt starts with Windows. Nothing else to do.\n\nLog: " + Config.LogFile,
                            MessageBoxIcon.Information);
                        return 0;

                    case "uninstall":
                        if (!IsAdmin()) return Elevate(args);
                        Installer.Uninstall();
                        Say(quiet, "NanoAV removed. The log, quarantine and backup folders in " + Config.BaseDirectory + " were kept.", MessageBoxIcon.Information);
                        return 0;

                    case "service":
                        Config.Audit = audit;
                        ServiceBase.Run(new NanoService());
                        return 0;

                    case "host":
                        // Run inside Sentinel until it sets the stop event (--stop-event <name>, default Global\Sentinel.Stop).
                        Config.Audit = audit;
                        using (EventWaitHandle stop = SentinelStopEvent(args))
                        {
                            Thread t = new Thread(delegate ()
                            {
                                try { Engine.Start(); }
                                catch (Exception ex) { Logger.Log("Fatal: engine failed to start: " + ex); }
                            });
                            t.IsBackground = true;
                            t.Name = "NanoAV.Engine";
                            t.Start();
                            stop.WaitOne();
                        }
                        try { Engine.Stop(); } catch (Exception ex) { Logger.Log("Stop error: " + ex.Message); }
                        return 0;

                    case "log":
                        Viewer.Show(Config.LogFile);
                        return 0;

                    default:
                        Say(quiet,
                            "NanoAV\n\n" +
                            "(no arguments)       install and start (asks for administrator once)\n" +
                            "install --audit     install, log only (nothing is killed, quarantined or blocked)\n" +
                            "uninstall           remove\n" +
                            "log                 view the log\n" +
                            "--quiet             no message boxes; result is the exit code",
                            MessageBoxIcon.Information);
                        return 2;
                }
            }
            catch (Exception ex)
            {
                Logger.Log("Fatal: " + ex);
                if (cmd != "service") Say(quiet, "Error: " + ex.Message + "\n\nSee " + Config.LogFile, MessageBoxIcon.Error);
                return 1;
            }
        }

        /// <summary>Manual-reset event Sentinel sets to stop this module: --stop-event &lt;name&gt;, default Global\Sentinel.Stop.</summary>
        private static EventWaitHandle SentinelStopEvent(string[] args)
        {
            string name = @"Global\Sentinel.Stop";
            int i = Array.FindIndex(args, delegate (string a) { return a.Trim('-', '/').ToLowerInvariant() == "stop-event"; });
            if (i >= 0 && i + 1 < args.Length) name = args[i + 1];
            bool created;
            return new EventWaitHandle(false, EventResetMode.ManualReset, name, out created);
        }

        private static bool Has(string[] args, string name)
        {
            return Array.Exists(args, delegate (string a) { return a.Trim('-', '/').ToLowerInvariant() == name; });
        }

        private static void Say(bool quiet, string text, MessageBoxIcon icon)
        {
            if (!quiet) MessageBox.Show(text, Title, MessageBoxButtons.OK, icon);
        }

        private static bool IsAdmin()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        /// <summary>Relaunch elevated: this is the single UAC prompt.</summary>
        private static int Elevate(string[] args)
        {
            ProcessStartInfo psi = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location);
            psi.UseShellExecute = true;
            psi.Verb = "runas";
            StringBuilder sb = new StringBuilder();
            foreach (string a in args) sb.Append('"').Append(a).Append("\" ");
            psi.Arguments = sb.ToString();
            try { Process.Start(psi); return 0; }
            catch { return 5; } // UAC declined
        }
    }
}
