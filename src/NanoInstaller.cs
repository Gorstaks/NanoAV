using System;
using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace NanoAV
{
    /// <summary>Installs the service through the service control manager API. No sc.exe, no schtasks, no regasm.</summary>
    internal static class Installer
    {
        private static IntPtr OpenScm()
        {
            IntPtr scm = Native.OpenSCManagerW(null, null, Native.SC_MANAGER_ALL_ACCESS);
            if (scm == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            return scm;
        }

        private static void WaitStopped(IntPtr svc, int ms)
        {
            DateTime end = DateTime.UtcNow.AddMilliseconds(ms);
            Native.SERVICE_STATUS st;
            while (DateTime.UtcNow < end)
            {
                if (!Native.QueryServiceStatus(svc, out st) || st.dwCurrentState == Native.SERVICE_STOPPED) return;
                Thread.Sleep(200);
            }
        }

        private static void StopService(IntPtr svc)
        {
            Native.SERVICE_STATUS st;
            Native.ControlService(svc, Native.SERVICE_CONTROL_STOP, out st);
            WaitStopped(svc, 20000);
        }

        public static void Install(bool audit)
        {
            string self = Assembly.GetExecutingAssembly().Location;
            string target = Config.InstalledExe;
            string binPath = "\"" + target + "\" service" + (audit ? " --audit" : "");

            RemoveLegacy();

            IntPtr scm = OpenScm();
            try
            {
                IntPtr svc = Native.OpenServiceW(scm, Config.ServiceName, Native.SERVICE_ALL_ACCESS);
                if (svc != IntPtr.Zero) { StopService(svc); }

                Directory.CreateDirectory(Config.InstallDirectory);
                Directory.CreateDirectory(Config.BaseDirectory);
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
                {
                    for (int i = 0; ; i++)
                    {
                        try { File.Copy(self, target, true); break; }
                        catch (IOException) { if (i >= 20) throw; Thread.Sleep(500); }
                    }
                }

                if (svc == IntPtr.Zero)
                {
                    svc = Native.CreateServiceW(scm, Config.ServiceName, "NanoAV", Native.SERVICE_ALL_ACCESS,
                        Native.SERVICE_WIN32_OWN_PROCESS, Native.SERVICE_AUTO_START, Native.SERVICE_ERROR_NORMAL,
                        binPath, null, IntPtr.Zero, null, null, null);
                    if (svc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                else
                {
                    if (!Native.ChangeServiceConfigW(svc, Native.SERVICE_NO_CHANGE, Native.SERVICE_AUTO_START, Native.SERVICE_NO_CHANGE,
                        binPath, null, IntPtr.Zero, null, null, null, "NanoAV"))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                SetDescription(svc, "Lightweight endpoint protection: file, memory, C2, beacon and reverse-shell detection.");
                SetRecovery(svc);

                Logger.Log("Installed to " + target + (audit ? " (audit mode)" : ""));

                if (!Native.StartServiceW(svc, 0, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err != 1056) throw new Win32Exception(err); // 1056 = already running
                }
                Native.CloseServiceHandle(svc);
            }
            finally { Native.CloseServiceHandle(scm); }
        }

        /// <summary>
        /// Install for Sentinel: Sentinel runs this exe from its own folder as a child ("host"), so there is no
        /// NanoAV service and no copy in Program Files\NanoAV. An earlier standalone install is removed.
        /// </summary>
        public static void InstallHosted()
        {
            RemoveService();
            RemoveLegacy();
            Directory.CreateDirectory(Config.BaseDirectory);
            RemoveProgramFolder();
            Logger.Log("Installed for Sentinel: " + Assembly.GetExecutingAssembly().Location);
        }

        private static void RemoveService()
        {
            IntPtr scm = OpenScm();
            try
            {
                IntPtr svc = Native.OpenServiceW(scm, Config.ServiceName, Native.SERVICE_ALL_ACCESS);
                if (svc != IntPtr.Zero)
                {
                    StopService(svc);
                    Native.DeleteService(svc);
                    Native.CloseServiceHandle(svc);
                }
            }
            finally { Native.CloseServiceHandle(scm); }
        }

        private static void RemoveProgramFolder()
        {
            string self = Assembly.GetExecutingAssembly().Location;
            try
            {
                if (Directory.Exists(Config.InstallDirectory) &&
                    !string.Equals(Path.GetDirectoryName(self), Config.InstallDirectory, StringComparison.OrdinalIgnoreCase))
                {
                    foreach (string f in Directory.GetFiles(Config.InstallDirectory, "*", SearchOption.AllDirectories))
                        File.SetAttributes(f, FileAttributes.Normal);
                    Directory.Delete(Config.InstallDirectory, true);
                }
            }
            catch { }
        }

        public static void Uninstall()
        {
            IntPtr scm = OpenScm();
            try
            {
                IntPtr svc = Native.OpenServiceW(scm, Config.ServiceName, Native.SERVICE_ALL_ACCESS);
                if (svc != IntPtr.Zero)
                {
                    StopService(svc);
                    Native.DeleteService(svc);
                    Native.CloseServiceHandle(svc);
                }
            }
            finally { Native.CloseServiceHandle(scm); }

            RemoveLegacy();
            Logger.Log("Uninstalled");

            // The program folder goes; the log, quarantine and backup folders under ProgramData stay.
            string self = Assembly.GetExecutingAssembly().Location;
            try
            {
                if (Directory.Exists(Config.InstallDirectory) &&
                    !string.Equals(Path.GetDirectoryName(self), Config.InstallDirectory, StringComparison.OrdinalIgnoreCase))
                    Directory.Delete(Config.InstallDirectory, true);
            }
            catch { }
        }

        /// <summary>
        /// Removes what 0.0.3 left behind: the renamed copy at ProgramData\NanoAV\NanoAV.dll, its install
        /// marker, the Run key value, and the COM registration (regasm).
        /// </summary>
        private static void RemoveLegacy()
        {
            try { File.Delete(Path.Combine(Config.BaseDirectory, "NanoAV.dll")); } catch { }
            try { File.Delete(Path.Combine(Config.BaseDirectory, ".installed")); } catch { }
            try
            {
                using (var run = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (run != null) run.DeleteValue("NanoAV", false);
                }
            }
            catch { }
            try
            {
                Microsoft.Win32.Registry.ClassesRoot.DeleteSubKeyTree("CLSID\\{A0B8E5D2-4F3C-4A1B-9C8F-7E6D5A4B3C2D}", false);
                Microsoft.Win32.Registry.ClassesRoot.DeleteSubKeyTree("NanoAV.Server", false);
            }
            catch { }
        }

        private static void SetDescription(IntPtr svc, string text)
        {
            IntPtr p = Marshal.StringToHGlobalUni(text);
            IntPtr info = Marshal.AllocHGlobal(IntPtr.Size);
            try
            {
                Marshal.WriteIntPtr(info, p);
                Native.ChangeServiceConfig2W(svc, Native.SERVICE_CONFIG_DESCRIPTION, info);
            }
            finally { Marshal.FreeHGlobal(info); Marshal.FreeHGlobal(p); }
        }

        /// <summary>Restart the service after a crash or if it is killed.</summary>
        private static void SetRecovery(IntPtr svc)
        {
            const uint SC_ACTION_RESTART = 1;
            Native.SC_ACTION[] acts = new Native.SC_ACTION[3];
            for (int i = 0; i < acts.Length; i++) { acts[i].Type = SC_ACTION_RESTART; acts[i].Delay = 1000; }
            int sz = Marshal.SizeOf(typeof(Native.SC_ACTION));
            IntPtr arr = Marshal.AllocHGlobal(sz * acts.Length);
            IntPtr info = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Native.SERVICE_FAILURE_ACTIONS)));
            try
            {
                for (int i = 0; i < acts.Length; i++) Marshal.StructureToPtr(acts[i], new IntPtr(arr.ToInt64() + i * sz), false);
                Native.SERVICE_FAILURE_ACTIONS fa = new Native.SERVICE_FAILURE_ACTIONS();
                fa.dwResetPeriod = 86400;
                fa.cActions = (uint)acts.Length;
                fa.lpsaActions = arr;
                Marshal.StructureToPtr(fa, info, false);
                Native.ChangeServiceConfig2W(svc, Native.SERVICE_CONFIG_FAILURE_ACTIONS, info);
            }
            finally { Marshal.FreeHGlobal(info); Marshal.FreeHGlobal(arr); }
        }
    }
}
