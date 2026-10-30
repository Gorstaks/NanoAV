# Changelog

All notable changes to NanoAV Lite will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.3] - 2026-10-28

### Added

- **ThreatFox IOC Feed Integration** - Download and cache threat intelligence from abuse.ch ThreatFox database (`NanoThreatFox.cs`)
- **DNS Query Monitoring** - Monitor DNS queries for beaconing/tunneling behavior with DGA detection (`NanoDnsMonitor.cs`)
- **Behavioral Correlation Engine** - Correlate multiple detection signals per process to detect attack chains (`NanoCorrelation.cs`)
- **Enhanced Scoring Engine** - Multi-signal scoring with category-based boosting (`NanoScoring.cs`)
- **Improved Beacon Detection** - Statistical analysis of connection timing with coefficient of variation (`NanoBeacon.cs`)
- **ThreatIntel Feed Blocking** - Block known-bad IPs from multiple threat feeds (`NanoThreatIntelFeed.cs`)

### Configuration Changes

New settings added to `NanoConfig.cs`:

| Setting | Default | Description |
|---------|---------|-------------|
| EnableThreatFox | false | Enable ThreatFox IOC integration |
| EnableDnsMonitoring | false | Enable DNS query monitoring |
| EnableCorrelation | false | Enable behavioral correlation |
| EnableScoring | false | Enable multi-signal scoring |
| EnableThreatIntelFeed | false | Enable ThreatIntel feed blocking |
| ThreatFoxRefreshHours | 6 | ThreatFox refresh interval (hours) |
| DnsPollIntervalSec | 15 | DNS polling interval (seconds) |
| RapidQueryThreshold | 50 | DNS rapid query threshold |
| EntropyThreshold | 4.0 | DNS entropy threshold for DGA detection |

### Updated Files

- `NanoConfig.cs` - Extended with v0.0.3 configuration settings
- `NanoComServer.cs` - Initialize new modules on startup
- `NanoAssemblyInfo.cs` - Assembly version updated to 0.0.3.0
- `build-nanoav.ps1` - Added System.Net.Http reference

### New Files

- `src/NanoThreatFox.cs` - ThreatFox IOC feed integration
- `src/NanoDnsMonitor.cs` - DNS query monitoring with DGA detection
- `src/NanoBeacon.cs` - Enhanced beacon detection with statistics
- `src/NanoCorrelation.cs` - Behavioral correlation engine
- `src/NanoScoring.cs` - Multi-signal scoring engine
- `src/NanoThreatIntelFeed.cs` - ThreatIntel feed blocking

### Build

- Build script: `.\build-nanoav.ps1`
- Output: `bin/NanoAV.dll`, `bin/NanoAV.exe`
- Release: `releases/0.0.3/`

### Notes

All new features are **opt-in** via configuration settings. Existing functionality remains unchanged for backward compatibility.

## [0.0.2] - 2026-10-28

### Added

- **Threat Response Queue** - Thread-safe queue for managing detected threats with severity-based handling (`NanoResponseQueue.cs`)
- **Whitelist Manager** - Persistent whitelist for trusted files, processes, domains, and IPs (`NanoWhitelist.cs`)
- **Enhanced Logging** - Color-coded console output mirroring Write-GLog behavior (`NanoLogger.cs` enhancements)
- **Behavioral Analysis Improvements** - Fileless detection, persistence mechanism scanning (`NanoBehavior.cs` enhancements)
- **Rootkit Detection** - Periodic scanning for suspicious module counts and process hollowing (`NanoComServer.cs` timers)
- **Browser Monitoring** - Monitors browser processes for credential access indicators (`NanoComServer.cs` timers)
- **Memory Cleanup** - Automatic working-set trimming when memory usage exceeds threshold (`NanoBehavior.cs`)
- **Domain Blocking** - Block entire domains (resolves to IPs and blocks them via firewall) (`NanoC2Engine.cs`)
- **Response Queue Processing** - Background timer that processes queued threats every 5 seconds (`NanoComServer.cs`)

### Configuration Changes

New settings added to `NanoConfig.cs`:

| Setting | Default | Description |
|---------|---------|-------------|
| HashCacheFile | `C:\ProgramData\NanoAV\cache.csv` | Cache file for hash lookups |
| WhitelistFile | `C:\ProgramData\NanoAV\whitelist.json` | Whitelist configuration file |
| MaxMemoryUsageMB | 500 | Memory cleanup threshold (MB) |
| MaxResponseQueueSize | 1000 | Maximum threats in response queue |
| EnableRootkitDetection | true | Enable rootkit scanning |
| EnableBrowserMonitoring | true | Enable browser process monitoring |
| RootkitPollSeconds | 20 | Rootkit scan interval (seconds) |
| RootkitLookbackSeconds | 60 | Rootkit lookback window (seconds) |
| CredentialScanInterval | 60 | Credential access scan interval |
| ProcessHollowingScanInterval | 30 | Process hollowing scan interval |
| ResponseQueueInterval | 5 | Response queue processing interval (seconds) |

### Updated Files

- `NanoConfig.cs` - Extended with Grok.ps1 configuration settings
- `NanoBehavior.cs` - Enhanced with memory cleanup and response queue integration
- `NanoLogger.cs` - Added color-coded console output
- `NanoComServer.cs` - Added timers for response queue, memory cleanup, behavior scans, rootkit detection, and browser monitoring
- `NanoC2Engine.cs` - Added domain blocking capability
- `NanoThreatAnalysis.cs` - Added whitelist checking before threat analysis
- `NanoAV.cs` - Assembly version updated to 0.0.2.0

### New Files

- `src/NanoResponseQueue.cs` - Thread-safe threat response queue management
- `src/NanoWhitelist.cs` - Whitelist manager with file/process/domain/IP tracking

### Build

- Build script: `.\build-nanoav.ps1`
- Output: `bin/NanoAV.dll`, `bin/NanoAV.exe`
- Release: `releases/0.0.2/`

## [0.0.1] - 2026-10-23

### Added

- Initial release
- Real-time file monitoring
- C2/beacon detection
- Reverse shell prevention
- Hash-based detection
- Threat intelligence integration

[0.0.2]: https://github.com/gorstak/NanoAV/releases/tag/v0.0.2
[0.0.1]: https://github.com/gorstak/NanoAV/releases/tag/v0.0.1
