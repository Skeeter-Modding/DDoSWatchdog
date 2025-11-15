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
2. **Automatic Blocking**: Abusive IPs are blocked via Windows Firewall (if enabled)
3. **Defensive Mode**: After 3 consecutive seconds of alerts, defensive mode activates
4. **Notifications**: System tray notifications alert you to security events

### System Tray Operation
- **Double-click**: Show/hide main window
- **Right-click menu**:
  - Show: Restore main window
  - Start/Stop Monitoring: Control packet capture
  - Toggle Defensive Mode: Manual defensive mode control
  - Exit: Close application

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
- `DDoSWatchdog_Block_{IP}` - For blocked IP addresses
- `DDoSWatchdog_Defense_{PORT}` - For defensive mode port blocks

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