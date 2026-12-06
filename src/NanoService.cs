using System;
using System.ServiceProcess;
using System.Threading;

namespace NanoAV
{
    internal sealed class NanoService : ServiceBase
    {
        public NanoService()
        {
            ServiceName = Config.ServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            // The initial scan and feed downloads can take far longer than the 30 s the SCM allows
            // for a service to start, so the engine starts on its own thread.
            Thread t = new Thread(delegate ()
            {
                try { Engine.Start(); }
                catch (Exception ex) { Logger.Log("Fatal: engine failed to start: " + ex); }
            });
            t.IsBackground = true;
            t.Name = "NanoAV.Engine";
            t.Start();
        }

        protected override void OnStop()
        {
            try { Engine.Stop(); } catch (Exception ex) { Logger.Log("Stop error: " + ex.Message); }
        }

        protected override void OnShutdown()
        {
            OnStop();
        }
    }
}
