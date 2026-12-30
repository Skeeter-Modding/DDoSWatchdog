# DDoS Watchdog for Windows 11

A sophisticated network monitoring and DDoS protection application built with .NET 8 WinForms, featuring real-time packet analysis, defensive capabilities, and system tray integration.

## Features

### Core Monitoring
- **Real-time Packet Capture**: Uses SharpPcap and PacketDotNet for high-performance packet analysis
- **Network Interface Selection**: Automatic detection and selection of network adapters
- **Live Statistics**: Real-time display of packets per second (PPS), throughput, and protocol breakdown
- **Interactive Charts**: Visual representation of network traffic patterns

### DDoS Detection Heuristics
- **High PPS Detection**: Configurable threshold for overall packet rate (default: 20,000 PPS)
- **Source IP Analysis**: Tracks unique source IPs over 1s and 10s windows
- **SYN Flood Detection**: Monitors TCP SYN packet ratios to detect SYN flood attacks
- **UDP/ICMP Flood Detection**: Separate thresholds for UDP (15,000 PPS) and ICMP (2,000 PPS) floods
- **Single-Source Monitoring**: Detects traffic spikes from individual IP addresses

### Defensive Capabilities
- **Automatic IP Blocking**: Integration with Windows Firewall for instant IP blocking
- **Defensive Mode**: Temporary enhanced security posture with stricter firewall rules
- **Kill-Switch**: Optional network interface cycling to break ongoing connections
- **High-Risk Port Blocking**: Automatic blocking of vulnerable ports (137-139, 445, 515, 135, 1900)

### System Integration
- **System Tray Operation**: Runs minimized in system tray with notification support
- **Auto-Start Support**: Optional startup with Windows via registry or scheduled tasks
- **Elevated Startup**: Administrator-level execution for full firewall control
- **Always-On Mode**: Automatic recovery and continuous monitoring
- **Single Instance**: Prevents multiple copies from running simultaneously
- **Custom Chart Visualization**: Professional real-time network traffic charts with custom rendering

## Requirements

### System Requirements
- Windows 11 (or Windows 10 with compatible version)
- .NET 8 Runtime
- Administrator privileges (for firewall integration)

### Dependencies
- **Npcap**: Required for packet capture (https://nmap.org/npcap/)
  - Install with WinPcap-compatible API enabled
- **NuGet Packages**:
  - SharpPcap (>=6.2.0)
  - PacketDotNet (>=1.4.7)
  - System.Windows.Forms.DataVisualization
  - System.Management

## Installation & Setup

### 1. Install Npcap
1. Download Npcap from https://nmap.org/npcap/
2. Install with "Install Npcap in WinPcap API-compatible Mode" checked
3. Restart your computer after installation

### 2. Build the Application
```powershell
# Clone or download the project
cd WatchDog_DDOS_PROTECTION

# Restore dependencies
dotnet restore

# Build the project
dotnet build

# Run the application
dotnet run
```

### 3. First-Time Setup
1. **Run as Administrator** (required for firewall integration)
2. **Select Network Interface**: Choose your active network adapter from the dropdown
3. **Configure Options**:
   - Enable "Auto-block abusive IPs" for automatic protection
   - Enable "Kill-Switch" for network interface cycling during attacks
   - Enable "Start with Windows" for automatic startup
   - Enable "Always-On" for continuous monitoring
   - Enable "Run as Administrator at startup" for elevated privileges

## Usage

### Basic Operation
1. **Start Monitoring**: Click "Start" to begin packet capture
2. **Monitor Status**: Watch the status badge and real-time statistics
3. **View Logs**: Check the log panel for detailed security events
4. **Analyze Charts**: Monitor traffic patterns in the PPS/Mbps chart

### Attack Response
When DDoS indicators are detected:
1. **Status Changes**: Status badge turns orange/red with "UNDER ATTACK"
2. **Automatic Blocking**: Abusive IPs are blocked via Windows Firewall (if enabled), subject to the safeguards in [Auto-block safety](#auto-block-safety) below
3. **Defensive Mode**: After 3 consecutive seconds of alerts, defensive mode activates
4. **Notifications**: System tray notifications alert you to security events

### System Tray Operation
- **Double-click**: Show/hide main window
- **Right-click menu**:
  - Show: Restore main window
  - Start/Stop Monitoring: Control packet capture
  - Toggle Defensive Mode: Manual defensive mode control
  - Unblock all auto-blocked IPs: Remove every current auto-block rule immediately
  - Exit: Close application (also removes all auto-block rules)

## Configuration

### Tunable Thresholds
The following constants in `Program.cs` can be adjusted for your environment:

```csharp
private const int PPS_THRESHOLD = 20000;           // Overall packets/sec
private const int UNIQUE_SRC_10S_THRESHOLD = 500;  // Unique IPs in 10s
private const int SYN_RATIO_THRESHOLD = 80;        // SYN flood % threshold
private const int UDP_FLOOD_PPS = 15000;           // UDP packets/sec
private const int ICMP_FLOOD_PPS = 2000;           // ICMP packets/sec
private const int SINGLE_SRC_PPS_THRESHOLD = 3000; // Single IP packets/sec
private const int AUTO_BLOCK_SUSTAINED_WINDOWS = 3; // Consecutive 1s windows over threshold before blocking
private const int AUTO_BLOCK_EXPIRY_MINUTES = 15;  // Auto-block lifetime before automatic removal
```

### Startup Options
Command-line arguments for advanced startup:
- `--tray`: Start minimized to system tray
- `--autostart`: Begin monitoring automatically
- `--alwayson`: Enable always-on mode

## Advanced Features

### Single-File Deployment
Build a self-contained executable:
```powershell
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

### Scheduled Task Setup
For elevated startup without UAC prompts, the application can create a scheduled task:
1. Check "Run as Administrator at startup"
2. Click "Apply Elevated Startup"
3. The task "DDoSWatchdogElevated" will be created

## Security Considerations

### Firewall Rules
The application creates Windows Firewall rules with the naming convention:
- `DDoSWatchdog_Block_{IP}` - For blocked IP addresses (IPv6 colons become `_`)
- `DDoSWatchdog_Defense_{PORT}` - For defensive mode port blocks

### Auto-block safety

Auto-block (off by default) is deliberately hard to trigger and self-cleaning:

- **Allowlist — never blocked:** loopback, private (RFC 1918), CGNAT, link-local,
  multicast, broadcast, and reserved/documentation/benchmarking ranges; IPv6
  unique-local/link-local/multicast; this machine's own addresses; its default
  gateways and DNS servers (refreshed automatically); and anything listed in
  `allowlist.txt` next to the executable (one IP or CIDR per line, `#` comments —
  see `allowlist.example.txt`). Put game/CDN servers you depend on in there.
- **Inbound-only evidence:** only packets addressed to one of this host's own
  unicast addresses count toward per-source rates. Outbound traffic and
  third-party traffic seen on the wire never make a source a "top talker", so a
  fast download does not get its server banned.
- **Sustained threshold:** a source must reach `SINGLE_SRC_PPS_THRESHOLD`
  (3,000 pps) in 3 consecutive 1-second windows before it is blocked. A
  one-second spike is never enough.
- **Expiry:** every block is deleted automatically after 15 minutes
  (`AUTO_BLOCK_EXPIRY_MINUTES`) by a cleanup timer. Blocks are also removed when
  the application exits, and stale `DDoSWatchdog_Block_*` rules left by older
  versions or a crash are swept on startup. No auto-block is permanent.
- **No duplicates:** one firewall rule per IP; re-triggering while blocked does
  not stack rules or extend the expiry. A pre-existing rule for the IP is
  adopted into the expiry tracker instead of duplicated.
- **Unblock path:** the "Unblock all auto-blocked IPs" button (main window) or
  tray-menu item removes all current auto-block rules immediately. To keep an
  address from being blocked again, add it to `allowlist.txt`.

> **Spoofing caveat:** UDP/ICMP/SYN source addresses can be spoofed, so no
> host-based auto-block can prove a source really sent the traffic. The
> allowlist, sustained threshold, and 15-minute expiry limit the damage a
> spoofed flood can do (it cannot get your gateway/DNS/LAN banned, and any
> third-party block lifts itself), but treat auto-block as a last resort and
> prefer upstream/provider filtering for real attacks.

### Permissions
- **Administrator rights**: Required for Windows Firewall integration
- **Network capture**: Requires Npcap driver installation
- **Registry access**: Used for storing user preferences and auto-start settings

## Troubleshooting

### Common Issues

**No Network Interfaces Listed**
- Ensure Npcap is installed with WinPcap API compatibility
- Run as Administrator
- Restart application after Npcap installation

**Firewall Blocking Not Working**
- Verify application is running as Administrator
- Check Windows Firewall is enabled
- Verify Windows Firewall service is running

**High CPU Usage**
- Reduce monitoring on high-traffic networks
- Adjust thresholds for your environment
- Consider interface-specific filtering

**Permission Errors**
- Always run as Administrator for full functionality
- Check UAC settings
- Verify user has administrative privileges

## License

This project is developed by James "Skeeter" for educational and security purposes. Use responsibly and in accordance with local laws and regulations.

## Support

For issues, questions, or contributions:
1. Check the log panel for error messages
2. Verify Npcap installation and WinPcap compatibility
3. Ensure administrative privileges
4. Review Windows Event Logs for system-level errors

---

**⚠️ Important**: This tool modifies Windows Firewall rules and network settings. Always test in a controlled environment before deploying in production networks.