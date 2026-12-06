using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace NanoAV
{
    /// <summary>Read-only log viewer (the "log" switch).</summary>
    internal static class Viewer
    {
        public static void Show(string path)
        {
            string text;
            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists) text = "(no log yet: " + path + ")";
                else
                {
                    // Show the tail of a large log; open with sharing so the running service can keep writing.
                    const int max = 2 * 1024 * 1024;
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        if (fs.Length > max) fs.Seek(-max, SeekOrigin.End);
                        using (StreamReader r = new StreamReader(fs))
                        {
                            text = r.ReadToEnd();
                            if (fi.Length > max) text = "(showing the last 2 MB)\n" + text;
                        }
                    }
                }
            }
            catch (Exception ex) { text = "Cannot read file: " + ex.Message; }

            Application.EnableVisualStyles();
            Form f = new Form();
            f.Text = "NanoAV - " + path;
            f.Width = 1000; f.Height = 650;
            f.StartPosition = FormStartPosition.CenterScreen;
            TextBox t = new TextBox();
            t.Multiline = true; t.ReadOnly = true; t.ScrollBars = ScrollBars.Both; t.WordWrap = false;
            t.Dock = DockStyle.Fill; t.Font = new Font("Consolas", 10f);
            t.Text = text.Replace("\r\n", "\n").Replace("\n", "\r\n");
            t.SelectionStart = t.Text.Length;
            t.ScrollToCaret();
            f.Controls.Add(t);
            Application.Run(f);
        }
    }
}
