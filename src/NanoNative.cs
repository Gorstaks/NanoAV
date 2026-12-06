using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;

namespace NanoAV
{
    // P/Invoke layer. Replaces PowerShell's Get-NetTCPConnection (via
    // iphlpapi!GetExtendedTcpTable) and the psapi!EmptyWorkingSet working-set
    // trim used by the original script.
    internal static class Native
    {
        [DllImport("psapi.dll")]
        public static extern bool EmptyWorkingSet(IntPtr hProcess);

        // GetExtendedTcpTable - enumerate TCP connections with owning PID.
        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable, ref int dwOutBufLen, bool sort,
            int ipVersion, int tableClass, int reserved);

        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;

        // MIB_TCPROW_OWNER_PID state 5 == ESTABLISHED, 2 == LISTEN.
        public const int STATE_ESTABLISHED = 5;
        public const int STATE_LISTEN = 2;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public uint localPort;   // bytes 0..1 used (network order)
            public uint remoteAddr;
            public uint remotePort;  // bytes 0..1 used (network order)
            public uint owningPid;
        }

        public sealed class TcpConnection
        {
            public int State;
            public string LocalAddress;
            public int LocalPort;
            public string RemoteAddress;
            public int RemotePort;
            public int OwningProcess;
        }

        public static List<TcpConnection> GetTcpConnections()
        {
            var result = new List<TcpConnection>();
            int bufferSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, AF_INET,
                TCP_TABLE_OWNER_PID_ALL, 0);

            IntPtr tcpTable = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint ret = GetExtendedTcpTable(tcpTable, ref bufferSize, true, AF_INET,
                    TCP_TABLE_OWNER_PID_ALL, 0);
                if (ret != 0) return result;

                int rowCount = Marshal.ReadInt32(tcpTable);
                IntPtr rowPtr = (IntPtr)((long)tcpTable + 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));

                for (int i = 0; i < rowCount; i++)
                {
                    var row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                    result.Add(new TcpConnection
                    {
                        State = (int)row.state,
                        LocalAddress = new IPAddress(row.localAddr).ToString(),
                        LocalPort = DecodePort(row.localPort),
                        RemoteAddress = new IPAddress(row.remoteAddr).ToString(),
                        RemotePort = DecodePort(row.remotePort),
                        OwningProcess = (int)row.owningPid
                    });
                    rowPtr = (IntPtr)((long)rowPtr + rowSize);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(tcpTable);
            }
            return result;
        }

        private static int DecodePort(uint port)
        {
            // Port is stored in network byte order in the low 16 bits.
            return ((int)(port & 0xFF) << 8) | (int)((port >> 8) & 0xFF);
        }

        // ---- service control manager (installer talks to the SCM directly, no sc.exe)
        public const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
        public const uint SERVICE_ALL_ACCESS = 0xF01FF;
        public const uint SERVICE_WIN32_OWN_PROCESS = 0x10;
        public const uint SERVICE_AUTO_START = 0x2;
        public const uint SERVICE_ERROR_NORMAL = 0x1;
        public const uint SERVICE_NO_CHANGE = 0xFFFFFFFF;
        public const uint SERVICE_CONTROL_STOP = 1;
        public const uint SERVICE_STOPPED = 1;
        public const uint SERVICE_CONFIG_DESCRIPTION = 1;
        public const uint SERVICE_CONFIG_FAILURE_ACTIONS = 2;

        [StructLayout(LayoutKind.Sequential)]
        public struct SERVICE_STATUS
        {
            public uint dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode, dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SC_ACTION { public uint Type; public uint Delay; }

        [StructLayout(LayoutKind.Sequential)]
        public struct SERVICE_FAILURE_ACTIONS
        {
            public uint dwResetPeriod;
            public IntPtr lpRebootMsg;
            public IntPtr lpCommand;
            public uint cActions;
            public IntPtr lpsaActions;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr OpenSCManagerW(string machine, string db, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateServiceW(IntPtr scm, string name, string display, uint access, uint type, uint start, uint err, string binPath, string group, IntPtr tag, string deps, string user, string pass);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool ChangeServiceConfigW(IntPtr svc, uint type, uint start, uint err, string binPath, string group, IntPtr tag, string deps, string user, string pass, string display);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool ChangeServiceConfig2W(IntPtr svc, uint level, IntPtr info);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool StartServiceW(IntPtr svc, uint argc, IntPtr argv);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool ControlService(IntPtr svc, uint control, out SERVICE_STATUS status);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool QueryServiceStatus(IntPtr svc, out SERVICE_STATUS status);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool DeleteService(IntPtr svc);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool CloseServiceHandle(IntPtr h);
    }
}
