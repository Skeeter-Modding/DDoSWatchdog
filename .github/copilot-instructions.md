# DDoS Watchdog Project Instructions

This is a .NET 8 WinForms application that provides network monitoring and DDoS protection capabilities for Windows 11.

## Project Requirements
- .NET 8 WinForms application
- Network packet capture using SharpPcap and PacketDotNet
- Real-time monitoring with defensive capabilities
- System tray integration
- Windows Firewall integration
- Auto-start functionality

## Key Features
- Network interface monitoring
- Real-time packet analysis
- DDoS detection heuristics
- Automatic IP blocking
- Defensive mode with kill-switch capability
- System tray notifications
- Elevated startup support

## Dependencies
- SharpPcap (>=6.2.0)
- PacketDotNet (>=1.4.7)
- System.Windows.Forms.DataVisualization
- Requires Npcap with WinPcap-compatible API

## Project Structure
- `Program.cs` - Main application code with WatchdogForm class
- `DDoSWatchdog.csproj` - Project configuration with NuGet packages
- `app.manifest` - Requires administrator privileges
- `README.md` - Comprehensive documentation
- `.vscode/tasks.json` - Build and run tasks

## Development Status
✅ Project scaffolded
✅ Dependencies configured
✅ Main application implemented
✅ Build system working
✅ VS Code tasks created
✅ Documentation complete

## Usage
Run `dotnet build` to build the project
Run `dotnet run` to start the application
Requires Npcap installation for packet capture functionality