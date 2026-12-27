# NanoAV

NanoAV watches Windows files, processes, memory and network activity for signs of malware. **Double-clicking the executable installs an automatic service with SYSTEM privileges.** It keeps running after the installer closes.

False alarms can affect legitimate files or interrupt programs. Review the [response behavior](#what-it-does), [online lookups](#online-sources) and [limits](#limits) before trying it on a spare PC. Keep an independent backup and your existing protection.

See [Use](#use) for service and uninstall commands. The project targets 64-bit Windows with .NET Framework 4.8.

## Build

```
build.bat
```

(or the `csc` line inside it, if `.bat` files are blocked on the machine). Output: `bin\NanoAV.exe`.

## Use

| Command | Effect |
|---|---|
| *(double-click)* | Install and start. One UAC prompt. |
| `install --audit` | Install, but log only. Nothing is killed, quarantined, deleted or blocked. Read the log for a few days, then run a plain install. |
| `uninstall` | Stop and delete the service and the program folder. The log, quarantine and backup folders are kept. |
| `log` | Open the log in the built-in viewer. |
| `--quiet` | No message boxes. The result is the exit code (0 ok, 1 failed, 2 unknown switch, 5 UAC declined). |

Install copies the exe to `%ProgramFiles%\NanoAV`, registers an auto-start service running as SYSTEM with restart-on-crash, and starts it. Running it again reinstalls in place. Installing over a 0.0.3 install removes its leftovers (`ProgramData\NanoAV\NanoAV.dll`, `.installed`, the Run key value and the COM registration).

## What it does

- **File monitoring.** Scans new and changed files in every user's Downloads, Desktop, `AppData\Roaming` and `AppData\Local\Temp`, and in `Windows\Temp`. Hash lookups against CIRCL (known good) and Cymru MHR, Authenticode signature checks, and a heuristic for unsigned DLLs in risky folders.
- **Process start.** A process whose image is in one of those risky locations goes through the same checks. Known malware is quarantined, which also stops the running process. All other processes are left alone.
- **C2 and reverse shells.** Scores connections (ports, address ranges, TLDs, beacon timing, IP rotation), matches reverse-shell command lines, kills the process and blocks the IP with a Windows Firewall rule.
- **Memory scan** every 5 minutes: processes with no image path, empty modules, or known attack-tool strings.
- **Also:** Feodo Tracker C2 IP blocking, DNS beaconing and DGA detection, behavioural correlation and scoring, threat-feed IP blocking, rootkit and process-hollowing checks, persistence and fileless-PowerShell checks, a response queue and a whitelist.

All thresholds and switches are constants in `src\NanoConfig.cs`.

## Online sources

Only services that need no account or API key are used:

- CIRCL hashlookup (known-good file hashes) and Team Cymru MHR (malware hashes), queried per file.
- abuse.ch Feodo Tracker botnet C2 IP blocklist, downloaded every 6 hours and cached in `feodo-ipblocklist.txt`. Established connections to a listed IP are blocked with a firewall rule (checked every 60 seconds).

## Where things are

`%ProgramData%\NanoAV`: `NanoAV.log`, `blocked.log`, `memory_hits.log`, `known_files.db`, `whitelist.json`, `Quarantine\`, `Backup\`. Alerts are also written to the Windows Application event log (source `NanoAV`).

## Expect false positives

The memory scan treats `amsi.dll`, `wdigest` and similar names among a process's loaded modules as attack-tool strings, and kills the process. That can hit PowerShell, Office and security tools. Use `install --audit` first and read the log.

## Limits

- A user with administrator rights can uninstall it. It resists non-admin tampering, not a determined admin.
- Profiles created after the service starts are watched after the next service restart.
- It uses WMI for process-start events and command lines. If WMI is blocked, those features log a message and stop, and the rest keeps running.
- The `ProgramData\NanoAV` folder inherits the default ProgramData permissions.
- Not tested here: install, uninstall and service start (they need elevation). The code compiles.

## Legal Disclaimer

**NanoAV is provided "AS IS" without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the authors or copyright holders be liable for any claim, damages, or other liability, whether in an action of contract, tort, or otherwise, arising from, out of, or in connection with the software or the use or other dealings in the software.**

This software is intended for educational and research purposes only. It is not a substitute for enterprise-grade antivirus or endpoint protection solutions. Users are responsible for ensuring compliance with applicable laws and regulations in their jurisdiction.

---

**Author**: Gorstak  
**License**: MIT  
**Project**: [NanoAV](https://github.com/Gorstaks/NanoAV)

## Release and build dependencies

- **Dependencies:** Windows PowerShell and the .NET Framework 4.8 compiler (`csc.exe`). The source has no NuGet dependencies.
- **Version:** update the assembly version in `src\NanoAssemblyInfo.cs`.
- **Build:** run `build.bat` from the repository root; it creates `bin\NanoAV.exe`.
- **Publish manually:** authenticate `gh` with `gh auth login`, then run `gh release create v<VERSION> bin\NanoAV.exe --title "NanoAV <VERSION>" --generate-notes`; alternatively create the tag/release in GitHub and upload the executable. Check workflow triggers before publishing manually.

## Code signing policy

Original project code is available under the [MIT license](LICENSE). Third-party components and artwork retain their own terms. See the [Code signing policy](SIGNING.md) for the proposed signing process, privacy information and removal instructions. No application has been submitted by this workflow. Existing downloads have not been signed through this workflow.
