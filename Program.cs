// DDoS Watchdog for Windows 11 – Fancy UI + Defensive Mode + Tray + Auto‑Start + Always‑On + Elevated Startup
// Author: James "Skeeter"
// .NET 8 WinForms (single-file)
// Requires: Npcap (https://nmap.org/npcap/) with WinPcap-compatible API
// NuGet: SharpPcap (>=6.2.0), PacketDotNet (>=1.4.7)
// Uses System.Windows.Forms.DataVisualization for charts

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;
using Microsoft.Win32;
using System.Text.RegularExpressions;
using System.Management;

[SupportedOSPlatform("windows")]
internal static class Program
{
    [STAThread]
    static void Main()
    {
        // Single-instance mutex (prevents multiple copies)
        using var m = new System.Threading.Mutex(true, "Global/DDoSWatchdog_Mutex", out bool isNew);
        if (!isNew) return;

        ApplicationConfiguration.Initialize();
        Application.Run(new WatchdogForm());
    }
}

public class WatchdogForm : Form
{
    // --- UI Controls ---
    private ComboBox ifaceCombo = new ComboBox(){ DropDownStyle = ComboBoxStyle.DropDownList, Width = 400, Height = 25 };
    private Button startBtn = new Button(){ Text = "▶ Start", Width = 80, Height = 35 };
    private Button stopBtn = new Button(){ Text = "⏹ Stop", Width = 80, Height = 35, Enabled = false };
    private CheckBox autoBlock = new CheckBox(){ Text = "🚫 Auto-block abusive IPs", Width = 200, Height = 20 };
    private CheckBox killSwitch = new CheckBox(){ Text = "⚡ Kill-Switch (disable NIC)", Width = 200, Height = 20 };
    private CheckBox chkAutoStart = new CheckBox(){ Text = "🚀 Start with Windows", Width = 180, Height = 20 };
    private CheckBox chkAlwaysOn = new CheckBox(){ Text = "🔄 Always-On mode", Width = 160, Height = 20 };
    private CheckBox chkElevatedAtStartup = new CheckBox(){ Text = "🔑 Run as Administrator", Width = 200, Height = 20 };
    private Button btnApplyElevated = new Button(){ Text = "Apply", Width = 80, Height = 25 };

    private Label statusBadge = new Label(){ 
        AutoSize = false, 
        Width = 150, 
        Height = 35, 
        TextAlign = System.Drawing.ContentAlignment.MiddleCenter,
        Text = "IDLE"
    };
    private TextBox logBox = new TextBox(){ 
        Multiline = true, 
        ScrollBars = ScrollBars.Vertical, 
        ReadOnly = true, 
        WordWrap = false 
    };
    private Label statsLbl = new Label(){ AutoSize = true };

    private SimpleChart ppsChart = new SimpleChart(){ Width = 1100, Height = 200 };

    // Tray
    private NotifyIcon tray = new NotifyIcon();
    private ContextMenuStrip trayMenu = new ContextMenuStrip();
    private ToolStripMenuItem? mStart, mStop, mToggleDefense, mShow, mExit;
    private bool exitRequested = false;

    // --- Capture / state ---
    private ICaptureDevice? device;
    private CancellationTokenSource? cts;

    private readonly ConcurrentDictionary<string,int> srcCount1s = new();
    private readonly ConcurrentDictionary<string,int> srcCount10s = new();
    private readonly ConcurrentDictionary<string,int> synCount1s = new();
    private readonly ConcurrentDictionary<string,int> udpCount1s = new();
    private readonly ConcurrentDictionary<string,int> icmpCount1s = new();

    private long pps, bps; // per-second
    private long bytesThisSecond = 0;
    private long packetsThisSecond = 0;
    private long tcpThisSecond = 0;

    private readonly System.Windows.Forms.Timer uiTimer = new() { Interval = 1000 };
    private readonly System.Windows.Forms.Timer defModeTimer = new() { Interval = 1000 };
    private readonly System.Windows.Forms.Timer alwaysOnTimer = new() { Interval = 5000 }; // retry every 5s

    // --- Heuristics (tunable) ---
    private const int PPS_THRESHOLD = 20000;           // packets/sec overall
    private const int UNIQUE_SRC_10S_THRESHOLD = 500;  // unique IPs in 10s window
    private const int SYN_RATIO_THRESHOLD = 80;        // % SYN of total TCP in last second (and syn>1000)
    private const int UDP_FLOOD_PPS = 15000;           // UDP packets/sec
    private const int ICMP_FLOOD_PPS = 2000;           // ICMP packets/sec
    private const int SINGLE_SRC_PPS_THRESHOLD = 3000; // from one IP in last second

    // Defensive Mode
    private bool defensiveMode = false;
    private int consecutiveAlertSeconds = 0;
    private int defensiveCountdown = 0; // seconds remaining

    public WatchdogForm()
    {
        Text = "DDoS Watchdog Pro – Network Security Suite";
        Width = 1200; Height = 900;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Regular);

        // Professional dark theme styling
        BackColor = System.Drawing.Color.FromArgb(30, 30, 30); // Professional dark background
        ForeColor = System.Drawing.Color.FromArgb(240, 240, 240); // Light text
        
        // Enhanced button styling
        ApplyModernButtonStyle(startBtn, System.Drawing.Color.FromArgb(0, 120, 215)); // Windows blue
        ApplyModernButtonStyle(stopBtn, System.Drawing.Color.FromArgb(196, 43, 28)); // Windows red
        ApplyModernButtonStyle(btnApplyElevated, System.Drawing.Color.FromArgb(107, 105, 214)); // Purple accent
        
        // Enhanced checkbox styling
        ApplyModernCheckboxStyle(autoBlock);
        ApplyModernCheckboxStyle(killSwitch);
        ApplyModernCheckboxStyle(chkAutoStart);
        ApplyModernCheckboxStyle(chkAlwaysOn);
        ApplyModernCheckboxStyle(chkElevatedAtStartup);

        // Layout with improved spacing and organization
        var headerPanel = CreateHeaderPanel();
        var controlsPanel = CreateControlsPanel();
        var statusPanel = CreateStatusPanel();
        var chartPanel = CreateChartPanel();
        var logPanel = CreateLogPanel();

        Controls.Add(logPanel);
        Controls.Add(chartPanel);
        Controls.Add(statusPanel);
        Controls.Add(controlsPanel);
        Controls.Add(headerPanel);

        // Initialize status
        SetStatus("IDLE", System.Drawing.Color.FromArgb(70, 70, 70));

        Load += (_,__) => { PopulateInterfaces(); InitTray(); LoadSettings(); AutoStartIfRequested(); };
        startBtn.Click += (_,__) => StartCapture();
        stopBtn.Click += (_,__) => StopCapture();
        chkAutoStart.CheckedChanged += (_,__) => SetAutoStart(chkAutoStart.Checked);
        chkAlwaysOn.CheckedChanged += (_,__) => SaveSetting("AlwaysOn", chkAlwaysOn.Checked ? "1" : "0");
        chkElevatedAtStartup.CheckedChanged += (_,__) => SaveSetting("ElevatedAtStartup", chkElevatedAtStartup.Checked ? "1" : "0");
        btnApplyElevated.Click += (_,__) => ApplyElevatedStartup(chkElevatedAtStartup.Checked);
        FormClosing += OnFormClosing;

        uiTimer.Tick += (_,__) => UpdateUi();
        defModeTimer.Tick += (_,__) => TickDefensiveMode();
        alwaysOnTimer.Tick += (_,__) => AlwaysOnMaintain();
        defModeTimer.Start();
        alwaysOnTimer.Start();
    }

    private void ApplyModernButtonStyle(Button btn, System.Drawing.Color accentColor)
    {
        btn.FlatStyle = FlatStyle.Flat;
        btn.FlatAppearance.BorderSize = 0;
        btn.BackColor = accentColor;
        btn.ForeColor = System.Drawing.Color.White;
        btn.Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold);
        btn.Cursor = Cursors.Hand;
        btn.Height = 35;
        
        // Add hover effects
        btn.MouseEnter += (s, e) => {
            if (btn.Enabled) {
                var brightness = accentColor.GetBrightness();
                var factor = brightness > 0.5 ? 0.8f : 1.2f;
                btn.BackColor = ControlPaint.Light(accentColor, factor);
            }
        };
        btn.MouseLeave += (s, e) => {
            if (btn.Enabled) btn.BackColor = accentColor;
        };
    }

    private void ApplyModernCheckboxStyle(CheckBox cb)
    {
        cb.ForeColor = System.Drawing.Color.FromArgb(240, 240, 240);
        cb.Font = new System.Drawing.Font("Segoe UI", 9F);
        cb.FlatStyle = FlatStyle.Flat;
        cb.FlatAppearance.BorderColor = System.Drawing.Color.FromArgb(100, 100, 100);
        cb.FlatAppearance.CheckedBackColor = System.Drawing.Color.FromArgb(0, 120, 215);
    }

    private Panel CreateHeaderPanel()
    {
        var panel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 80,
            BackColor = System.Drawing.Color.FromArgb(40, 40, 40),
            Padding = new Padding(20, 15, 20, 15)
        };

        var titleLabel = new Label
        {
            Text = "🛡️ DDoS Watchdog Pro",
            Font = new System.Drawing.Font("Segoe UI", 18F, System.Drawing.FontStyle.Bold),
            ForeColor = System.Drawing.Color.FromArgb(0, 120, 215),
            AutoSize = true,
            Location = new System.Drawing.Point(20, 20)
        };

        var subtitleLabel = new Label
        {
            Text = "Advanced Network Security & DDoS Protection Suite",
            Font = new System.Drawing.Font("Segoe UI", 10F),
            ForeColor = System.Drawing.Color.FromArgb(180, 180, 180),
            AutoSize = true,
            Location = new System.Drawing.Point(25, 50)
        };

        panel.Controls.Add(titleLabel);
        panel.Controls.Add(subtitleLabel);
        return panel;
    }

    private Panel CreateControlsPanel()
    {
        var panel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 120,
            BackColor = System.Drawing.Color.FromArgb(35, 35, 35),
            Padding = new Padding(20, 15, 20, 15)
        };

        // Interface selection group
        var interfaceGroup = new GroupBox
        {
            Text = "Network Interface",
            ForeColor = System.Drawing.Color.FromArgb(200, 200, 200),
            Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold),
            Location = new System.Drawing.Point(20, 10),
            Size = new System.Drawing.Size(550, 50),
            FlatStyle = FlatStyle.Flat
        };

        ifaceCombo.Location = new System.Drawing.Point(10, 20);
        ifaceCombo.Width = 400;
        ifaceCombo.Height = 25;
        ifaceCombo.Font = new System.Drawing.Font("Segoe UI", 9F);
        
        startBtn.Location = new System.Drawing.Point(420, 18);
        stopBtn.Location = new System.Drawing.Point(470, 18);

        interfaceGroup.Controls.Add(ifaceCombo);
        interfaceGroup.Controls.Add(startBtn);
        interfaceGroup.Controls.Add(stopBtn);

        // Status display
        statusBadge.Location = new System.Drawing.Point(590, 25);
        statusBadge.Size = new System.Drawing.Size(150, 35);
        statusBadge.Font = new System.Drawing.Font("Segoe UI", 10F, System.Drawing.FontStyle.Bold);
        statusBadge.BorderStyle = BorderStyle.None;
        statusBadge.BackColor = System.Drawing.Color.FromArgb(70, 70, 70);
        statusBadge.ForeColor = System.Drawing.Color.White;

        // Options group
        var optionsGroup = new GroupBox
        {
            Text = "Protection Options",
            ForeColor = System.Drawing.Color.FromArgb(200, 200, 200),
            Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold),
            Location = new System.Drawing.Point(20, 65),
            Size = new System.Drawing.Size(750, 45),
            FlatStyle = FlatStyle.Flat
        };

        autoBlock.Location = new System.Drawing.Point(10, 18);
        killSwitch.Location = new System.Drawing.Point(220, 18);
        chkAutoStart.Location = new System.Drawing.Point(480, 18);
        btnApplyElevated.Location = new System.Drawing.Point(650, 15);
        btnApplyElevated.Size = new System.Drawing.Size(90, 25);

        optionsGroup.Controls.Add(autoBlock);
        optionsGroup.Controls.Add(killSwitch);
        optionsGroup.Controls.Add(chkAutoStart);
        optionsGroup.Controls.Add(btnApplyElevated);

        panel.Controls.Add(interfaceGroup);
        panel.Controls.Add(statusBadge);
        panel.Controls.Add(optionsGroup);
        return panel;
    }

    private Panel CreateStatusPanel()
    {
        var panel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 60,
            BackColor = System.Drawing.Color.FromArgb(25, 25, 25),
            Padding = new Padding(20, 10, 20, 10)
        };

        var advancedGroup = new GroupBox
        {
            Text = "Advanced Settings",
            ForeColor = System.Drawing.Color.FromArgb(200, 200, 200),
            Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold),
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat
        };

        chkAlwaysOn.Location = new System.Drawing.Point(15, 25);
        chkElevatedAtStartup.Location = new System.Drawing.Point(220, 25);

        statsLbl.Location = new System.Drawing.Point(450, 25);
        statsLbl.Font = new System.Drawing.Font("Consolas", 9F);
        statsLbl.ForeColor = System.Drawing.Color.FromArgb(100, 200, 100);

        advancedGroup.Controls.Add(chkAlwaysOn);
        advancedGroup.Controls.Add(chkElevatedAtStartup);
        advancedGroup.Controls.Add(statsLbl);

        panel.Controls.Add(advancedGroup);
        return panel;
    }

    private Panel CreateChartPanel()
    {
        var panel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 250,
            BackColor = System.Drawing.Color.FromArgb(30, 30, 30),
            Padding = new Padding(20, 10, 20, 10)
        };

        var chartGroup = new GroupBox
        {
            Text = "Network Traffic Analysis",
            ForeColor = System.Drawing.Color.FromArgb(200, 200, 200),
            Font = new System.Drawing.Font("Segoe UI", 10F, System.Drawing.FontStyle.Bold),
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat
        };

        ConfigureChart();
        ppsChart.Dock = DockStyle.Fill;
        ppsChart.BackColor = System.Drawing.Color.FromArgb(35, 35, 35);

        chartGroup.Controls.Add(ppsChart);
        panel.Controls.Add(chartGroup);
        return panel;
    }

    private Panel CreateLogPanel()
    {
        var panel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = System.Drawing.Color.FromArgb(25, 25, 25),
            Padding = new Padding(20, 10, 20, 20)
        };

        var logGroup = new GroupBox
        {
            Text = "Security Event Log",
            ForeColor = System.Drawing.Color.FromArgb(200, 200, 200),
            Font = new System.Drawing.Font("Segoe UI", 10F, System.Drawing.FontStyle.Bold),
            Dock = DockStyle.Fill,
            FlatStyle = FlatStyle.Flat
        };

        logBox.Dock = DockStyle.Fill;
        logBox.BackColor = System.Drawing.Color.FromArgb(20, 20, 20);
        logBox.ForeColor = System.Drawing.Color.FromArgb(220, 220, 220);
        logBox.Font = new System.Drawing.Font("Consolas", 9F);
        logBox.BorderStyle = BorderStyle.None;

        logGroup.Controls.Add(logBox);
        panel.Controls.Add(logGroup);
        return panel;
    }

    private void InitTray()
    {
        tray.Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        mShow = new ToolStripMenuItem("Show", null, (_,__) => ShowFromTray());
        mStart = new ToolStripMenuItem("Start Monitoring", null, (_,__) => StartCapture());
        mStop = new ToolStripMenuItem("Stop", null, (_,__) => StopCapture());
        mToggleDefense = new ToolStripMenuItem("Toggle Defensive Mode", null, (_,__) => { if (defensiveMode) ExitDefensiveMode(); else EnterDefensiveMode(60); });
        mExit = new ToolStripMenuItem("Exit", null, (_,__) => { exitRequested = true; tray.Visible = false; Close(); });
        trayMenu.Items.AddRange(new ToolStripItem[]{ mShow, new ToolStripSeparator(), mStart, mStop, mToggleDefense, new ToolStripSeparator(), mExit });
        tray.ContextMenuStrip = trayMenu;
        tray.Text = "DDoS Watchdog";
        tray.DoubleClick += (_,__) => ShowFromTray();
        tray.Visible = true;
    }

    private void ShowFromTray()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        if (!exitRequested && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            tray.BalloonTipTitle = "DDoS Watchdog";
            tray.BalloonTipText = "Still running in the tray. Right‑click the shield icon for options.";
            tray.ShowBalloonTip(2000);
        }
        else
        {
            StopCapture();
        }
    }

    private void ConfigureChart()
    {
        ppsChart.BackColor = System.Drawing.Color.FromArgb(40, 40, 40);
        ppsChart.ForeColor = System.Drawing.Color.FromArgb(200, 200, 200);
        ppsChart.BorderStyle = BorderStyle.FixedSingle;
        ppsChart.SetupSeries("Packets/sec", System.Drawing.Color.FromArgb(0, 150, 255));
        ppsChart.SetupSeries("Throughput (Mbps)", System.Drawing.Color.FromArgb(255, 100, 100));
    }

    private void PopulateInterfaces()
    {
        ifaceCombo.Items.Clear();
        ifaceCombo.BackColor = System.Drawing.Color.FromArgb(50, 50, 50);
        ifaceCombo.ForeColor = System.Drawing.Color.White;
        ifaceCombo.FlatStyle = FlatStyle.Flat;
        
        try
        {
            foreach (var dev in CaptureDeviceList.Instance)
            {
                ifaceCombo.Items.Add(new DevWrapper(dev));
            }
            
            if (ifaceCombo.Items.Count > 0) 
            {
                ifaceCombo.SelectedIndex = 0;
                Log("🟢 Network interfaces loaded successfully");
            }
            else
            {
                Log("⚠️ No network interfaces found. Please install Npcap with WinPcap API compatibility");
                ifaceCombo.Items.Add("No interfaces available - Install Npcap");
            }
        }
        catch (Exception ex)
        {
            Log($"❌ Failed to load network interfaces: {ex.Message}");
            ifaceCombo.Items.Add("Error loading interfaces - Check admin privileges");
        }
        
        Log("📋 Interface selection ready. Choose your active network adapter.");
    }

    private void StartCapture()
    {
        if (device != null) return;
        if (ifaceCombo.SelectedItem is not DevWrapper wrap) { MessageBox.Show("Pick an interface first."); return; }

        device = wrap.Device;
        device.OnPacketArrival += OnPacket;
        device.Open();
        device.Filter = "ip or ip6";

        SaveSetting("LastInterfaceIndex", ifaceCombo.SelectedIndex.ToString());

        cts = new CancellationTokenSource();
        Task.Run(() => device.Capture(), cts.Token);
        uiTimer.Start();

        startBtn.Enabled = false; stopBtn.Enabled = true; ifaceCombo.Enabled = false;
        SetStatus("MONITORING", System.Drawing.Color.SteelBlue);
        Log($"Started capture on: {device.Description}");
    }

    private void StopCapture()
    {
        try
        {
            uiTimer.Stop();
            cts?.Cancel();
            if (device != null)
            {
                device.OnPacketArrival -= OnPacket;
                try { device.Close(); } catch {}
            }
        }
        finally
        {
            device = null; cts = null;
            startBtn.Enabled = true; stopBtn.Enabled = false; ifaceCombo.Enabled = true;
            if (!defensiveMode) SetStatus("IDLE", System.Drawing.Color.SlateGray);
            Log("Stopped capture.");
        }
    }

    private void OnPacket(object? sender, PacketCapture e)
    {
        try
        {
            var raw = Packet.ParsePacket(e.Device.LinkType, e.Data.ToArray());
            var ip = raw.Extract<IPPacket>();
            if (ip == null) return;

            Interlocked.Add(ref bytesThisSecond, ip.TotalLength);
            Interlocked.Increment(ref packetsThisSecond);

            var src = ip.SourceAddress.ToString();
            srcCount1s.AddOrUpdate(src, 1, (_,v)=>v+1);
            srcCount10s.AddOrUpdate(src, 1, (_,v)=>v+1);

            if (ip.Protocol == ProtocolType.Tcp)
            {
                Interlocked.Increment(ref tcpThisSecond);
                var tcp = ip.Extract<TcpPacket>();
                if (tcp != null && tcp.Synchronize && !tcp.Acknowledgment)
                    synCount1s.AddOrUpdate(src, 1, (_,v)=>v+1);
            }
            else if (ip.Protocol == ProtocolType.Udp)
            {
                udpCount1s.AddOrUpdate(src, 1, (_,v)=>v+1);
            }
            else if (ip.Protocol == ProtocolType.Icmp || ip.Protocol == ProtocolType.IcmpV6)
            {
                icmpCount1s.AddOrUpdate(src, 1, (_,v)=>v+1);
            }
        }
        catch { /* ignore malformed */ }
    }

    private void UpdateUi()
    {
        // roll up per-second
        pps = Interlocked.Exchange(ref packetsThisSecond, 0);
        bps = Interlocked.Exchange(ref bytesThisSecond, 0) * 8;
        var tcp = Interlocked.Exchange(ref tcpThisSecond, 0);

        var syn = synCount1s.Sum(kv => kv.Value);
        var udp = udpCount1s.Sum(kv => kv.Value);
        var icmp = icmpCount1s.Sum(kv => kv.Value);

        var unique1s = srcCount1s.Count;
        var unique10s = srcCount10s.Count;
        var synRatio = tcp > 0 ? (int)(syn * 100 / Math.Max(1,tcp)) : 0;

        statsLbl.Text = $"PPS: {pps:n0} | Throughput: {bps/1_000_000.0:F2} Mbps | Unique Src(1s/10s): {unique1s}/{unique10s} | TCP SYN/s: {syn:n0} ({synRatio}%) | UDP/s: {udp:n0} | ICMP/s: {icmp:n0}";

        // Push into chart
        PushChartPoint("Packets/sec", pps);
        PushChartPoint("Throughput (Mbps)", bps/1_000_000.0);

        // Evaluate heuristics
        var alerts = new List<string>();
        if (pps > PPS_THRESHOLD) alerts.Add($"High PPS {pps:n0}");
        if (unique10s > UNIQUE_SRC_10S_THRESHOLD) alerts.Add($"Many unique sources in 10s: {unique10s:n0}");
        if (synRatio >= SYN_RATIO_THRESHOLD && syn > 1000) alerts.Add($"SYN flood suspected ({synRatio}% of TCP)");
        if (udp > UDP_FLOOD_PPS) alerts.Add($"UDP flood suspected {udp:n0} PPS");
        if (icmp > ICMP_FLOOD_PPS) alerts.Add($"ICMP flood suspected {icmp:n0} PPS");

        var topTalkers = srcCount1s.OrderByDescending(kv => kv.Value).Take(5).ToArray();
        foreach (var kv in topTalkers)
        {
            if (kv.Value > SINGLE_SRC_PPS_THRESHOLD)
                alerts.Add($"Single-source spike {kv.Value:n0} from {kv.Key}");
        }

        if (alerts.Count > 0)
        {
            consecutiveAlertSeconds++;
            SetStatus("UNDER ATTACK", System.Drawing.Color.OrangeRed);
            tray.Text = $"DDoS Watchdog – UNDER ATTACK ({pps:n0} pps)";
            if (consecutiveAlertSeconds == 1)
            {
                var msg = string.Join("; ", alerts);
                if (msg.Length > 180) msg = msg.Substring(0, 180) + "…";
                tray.BalloonTipTitle = "DDoS indicators detected";
                tray.BalloonTipText = msg;
                tray.ShowBalloonTip(1500);
            }
            Log("⚠️ DDoS indicators: " + string.Join("; ", alerts));

            if (autoBlock.Checked)
            {
                foreach (var kv in topTalkers)
                {
                    if (kv.Value >= SINGLE_SRC_PPS_THRESHOLD)
                        TryFirewallBlock(kv.Key);
                }
            }

            if (!defensiveMode && consecutiveAlertSeconds >= 3)
                EnterDefensiveMode(60); // 60s window (tunable)
        }
        else
        {
            consecutiveAlertSeconds = Math.Max(0, consecutiveAlertSeconds - 1);
            tray.Text = "DDoS Watchdog – Monitoring";
            if (!defensiveMode) SetStatus("MONITORING", System.Drawing.Color.SteelBlue);
        }

        // Decay/clear 1s windows
        srcCount1s.Clear(); synCount1s.Clear(); udpCount1s.Clear(); icmpCount1s.Clear();

        // Decay 10s window
        if (_tenSecTicker++ % 10 == 0) srcCount10s.Clear();
    }
    private int _tenSecTicker = 0;

    private void PushChartPoint(string seriesName, double value)
    {
        ppsChart.AddDataPoint(seriesName, value);
    }

    // --- Defensive Mode ---
    private void EnterDefensiveMode(int seconds)
    {
        defensiveMode = true;
        defensiveCountdown = seconds;
        SetStatus("DEFENSIVE MODE", System.Drawing.Color.Crimson);
        tray.BalloonTipTitle = "Defensive Mode engaged";
        tray.BalloonTipText = $"Stricter firewall; {(killSwitch.Checked ? "NIC cycle" : "no NIC cycle")}.";
        tray.ShowBalloonTip(1200);
        Log($"🛡️ Entering DEFENSIVE MODE for {seconds}s: tightening firewall and dropping connections...");

        RunHidden("netsh", "advfirewall set allprofiles state on");

        if (killSwitch.Checked)
        {
            var alias = ResolveInterfaceAlias(device);
            if (!string.IsNullOrEmpty(alias))
            {
                Task.Run(async () =>
                {
                    Log($"Kill‑Switch: disabling interface '{alias}' for 5s...");
                    RunHidden("netsh", $"interface set interface \"{alias}\" admin=disabled");
                    await Task.Delay(5000);
                    RunHidden("netsh", $"interface set interface \"{alias}\" admin=enabled");
                    Log("Kill‑Switch: interface re‑enabled.");
                });
            }
            else Log("Kill‑Switch: could not resolve interface alias; skipped.");
        }

        int[] highRisk = {137,138,139,445,515,135,1900};
        foreach (var p in highRisk)
        {
            RunHidden("netsh", $"advfirewall firewall add rule name=\"DDoSWatchdog_Defense_{p}\" dir=in action=block protocol=TCP localport={p} enable=yes");
            RunHidden("netsh", $"advfirewall firewall add rule name=\"DDoSWatchdog_Defense_{p}_UDP\" dir=in action=block protocol=UDP localport={p} enable=yes");
        }
    }

    private void ExitDefensiveMode()
    {
        if (!defensiveMode) return;
        defensiveMode = false; defensiveCountdown = 0;
        SetStatus("MONITORING", System.Drawing.Color.SteelBlue);
        tray.BalloonTipTitle = "Defensive Mode ended";
        tray.BalloonTipText = "Returning to normal monitoring.";
        tray.ShowBalloonTip(1000);
        Log("🛡️ Defensive mode ended.");
    }

    private void TickDefensiveMode()
    {
        if (!defensiveMode) return;
        defensiveCountdown--;
        statusBadge.Text = $"DEFENSE: {Math.Max(0,defensiveCountdown)}s";
        if (defensiveCountdown <= 0) ExitDefensiveMode();
    }

    private void AlwaysOnMaintain()
    {
        if (!chkAlwaysOn.Checked) return;
        // If capture is not active, try to start it automatically
        if (device == null && ifaceCombo.Items.Count > 0)
        {
            try { StartCapture(); } catch { }
        }
    }

    private void TryFirewallBlock(string ip)
    {
        if (!IPAddress.TryParse(ip, out _)) return;
        var ruleName = $"DDoSWatchdog_Block_{ip}";
        RunHidden("netsh", $"advfirewall firewall add rule name=\"{ruleName}\" dir=in action=block remoteip={ip} enable=yes");
        Log($"Auto‑blocked {ip} via Windows Firewall.");
    }

    private void RunHidden(string exe, string args)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args){ CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, Verb = "runas"};
            using var p = Process.Start(psi);
            p?.WaitForExit(4000);
        }
        catch (Exception ex)
        {
            Log($"Command failed: {exe} {args} -> {ex.Message}");
        }
    }

    private void SetStatus(string text, System.Drawing.Color color)
    {
        statusBadge.Text = text;
        statusBadge.BackColor = color;
        
        // Add subtle animation effect
        var originalSize = statusBadge.Size;
        statusBadge.Size = new System.Drawing.Size(originalSize.Width + 4, originalSize.Height + 2);
        
        var timer = new System.Windows.Forms.Timer { Interval = 150 };
        timer.Tick += (s, e) => {
            statusBadge.Size = originalSize;
            timer.Stop();
            timer.Dispose();
        };
        timer.Start();
        
        // Update status badge appearance based on state
        switch (text)
        {
            case "IDLE":
                statusBadge.ForeColor = System.Drawing.Color.White;
                statusBadge.Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold);
                break;
            case "MONITORING":
                statusBadge.ForeColor = System.Drawing.Color.White;
                statusBadge.Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold);
                break;
            case "UNDER ATTACK":
                statusBadge.ForeColor = System.Drawing.Color.White;
                statusBadge.Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold);
                // Add blinking effect for critical alerts
                BlinkStatusBadge();
                break;
            case var s when s.StartsWith("DEFENSE:"):
                statusBadge.ForeColor = System.Drawing.Color.Yellow;
                statusBadge.Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold);
                break;
            case "DEFENSIVE MODE":
                statusBadge.ForeColor = System.Drawing.Color.Yellow;
                statusBadge.Font = new System.Drawing.Font("Segoe UI", 9F, System.Drawing.FontStyle.Bold);
                break;
        }
    }

    private void BlinkStatusBadge()
    {
        var blinkTimer = new System.Windows.Forms.Timer { Interval = 500 };
        var blinkCount = 0;
        var originalColor = statusBadge.BackColor;
        
        blinkTimer.Tick += (s, e) => {
            if (blinkCount % 2 == 0)
                statusBadge.BackColor = System.Drawing.Color.FromArgb(255, 100, 100);
            else
                statusBadge.BackColor = originalColor;
            
            blinkCount++;
            if (blinkCount >= 6) // Blink 3 times
            {
                statusBadge.BackColor = originalColor;
                blinkTimer.Stop();
                blinkTimer.Dispose();
            }
        };
        blinkTimer.Start();
    }

    private void Log(string msg)
    {
        var timestamp = DateTime.Now.ToString("HH:mm:ss.fff");
        var line = $"[{timestamp}] {msg}\r\n";
        
        // Color-coded logging (basic implementation for plain TextBox)
        if (msg.Contains("⚠️") || msg.Contains("ATTACK") || msg.Contains("blocked"))
        {
            // For critical messages, we could enhance this with a RichTextBox in the future
            line = $"[{timestamp}] 🔴 {msg}\r\n";
        }
        else if (msg.Contains("🛡️") || msg.Contains("DEFENSIVE"))
        {
            line = $"[{timestamp}] 🟡 {msg}\r\n";
        }
        else if (msg.Contains("Started") || msg.Contains("Loaded"))
        {
            line = $"[{timestamp}] 🟢 {msg}\r\n";
        }
        
        // Thread-safe UI update
        if (logBox.InvokeRequired)
        {
            logBox.Invoke(new Action(() => {
                logBox.AppendText(line);
                logBox.SelectionStart = logBox.Text.Length;
                logBox.ScrollToCaret();
                
                // Limit log size to prevent memory issues
                if (logBox.Lines.Length > 1000)
                {
                    var lines = logBox.Lines;
                    logBox.Lines = lines.Skip(200).ToArray();
                }
            }));
        }
        else
        {
            logBox.AppendText(line);
            logBox.SelectionStart = logBox.Text.Length;
            logBox.ScrollToCaret();
            
            // Limit log size to prevent memory issues
            if (logBox.Lines.Length > 1000)
            {
                var lines = logBox.Lines;
                logBox.Lines = lines.Skip(200).ToArray();
            }
        }
    }

    // === Settings (Registry HKCU) & Auto-start ===
    private void LoadSettings()
    {
        chkAutoStart.Checked = IsAutoStartEnabled();
        chkAlwaysOn.Checked = ReadSetting("AlwaysOn") == "1";
        chkElevatedAtStartup.Checked = ReadSetting("ElevatedAtStartup") == "1";
        var lastIdxStr = ReadSetting("LastInterfaceIndex");
        if (int.TryParse(lastIdxStr, out var i) && i >= 0 && i < ifaceCombo.Items.Count) ifaceCombo.SelectedIndex = i;
    }

    private void AutoStartIfRequested()
    {
        var args = Environment.GetCommandLineArgs();
        bool trayStart = args.Contains("--tray") || args.Contains("/tray");
        bool autoStart = args.Contains("--autostart") || args.Contains("/autostart");
        bool alwaysOn = args.Contains("--alwayson") || args.Contains("/alwayson");
        if (trayStart) { Hide(); }
        if (alwaysOn) { chkAlwaysOn.Checked = true; }
        if (autoStart)
        {
            if (ifaceCombo.Items.Count > 0) StartCapture();
        }
    }

    private void SetAutoStart(bool enable)
    {
        try
        {
            using var k = Registry.CurrentUser.CreateSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
            if (enable)
            {
                var exe = Application.ExecutablePath.Replace("\"", "\"\"");
                k.SetValue("DDoSWatchdog", $"\"{exe}\" --tray --autostart --alwayson");
            }
            else
            {
                k.DeleteValue("DDoSWatchdog", false);
            }
        }
        catch (Exception ex)
        {
            Log($"Failed to set auto-start: {ex.Message}");
        }
    }

    private void ApplyElevatedStartup(bool enable)
    {
        // Create/Delete a Scheduled Task that runs at logon with highest privileges
        try
        {
            if (enable)
            {
                var exe = Application.ExecutablePath.Replace("\"", "\"\"");
                var command = $"/Create /TN \"DDoSWatchdogElevated\" /SC ONLOGON /RL HIGHEST /TR \"\"{exe}\" --tray --autostart --alwayson\" /F";
                RunHidden("schtasks", command);
                Log("Created elevated startup task.");
            }
            else
            {
                RunHidden("schtasks", "/Delete /TN \"DDoSWatchdogElevated\" /F");
                Log("Removed elevated startup task.");
            }
        }
        catch (Exception ex)
        {
            Log($"Elevated startup change failed: {ex.Message}");
        }
    }

    private bool IsAutoStartEnabled()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
            if (k == null) return false;
            return k.GetValue("DDoSWatchdog") != null;
        }
        catch { return false; }
    }

    private void SaveSetting(string name, string value)
    {
        try
        {
            using var k = Registry.CurrentUser.CreateSubKey("Software\\DDoSWatchdog");
            k.SetValue(name, value);
        }
        catch {}
    }
    private string ReadSetting(string name)
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey("Software\\DDoSWatchdog");
            return k?.GetValue(name)?.ToString() ?? string.Empty;
        }
        catch { return string.Empty; }
    }

    private class SimpleChart : Panel
    {
        private Dictionary<string, List<double>> dataSeries = new Dictionary<string, List<double>>();
        private Dictionary<string, System.Drawing.Color> seriesColors = new Dictionary<string, System.Drawing.Color>();
        private const int MaxDataPoints = 120;
        private double maxValue = 1.0;

        public SimpleChart()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.DoubleBuffer, true);
            BackColor = System.Drawing.Color.FromArgb(40, 40, 40);
            ForeColor = System.Drawing.Color.White;
        }

        public void SetupSeries(string name, System.Drawing.Color color)
        {
            if (!dataSeries.ContainsKey(name))
            {
                dataSeries[name] = new List<double>();
                seriesColors[name] = color;
            }
        }

        public void AddDataPoint(string seriesName, double value)
        {
            if (!dataSeries.ContainsKey(seriesName))
                SetupSeries(seriesName, System.Drawing.Color.Blue);

            var series = dataSeries[seriesName];
            series.Add(value);

            if (series.Count > MaxDataPoints)
                series.RemoveAt(0);

            // Update max value for scaling
            var allValues = dataSeries.Values.SelectMany(s => s);
            if (allValues.Any())
            {
                maxValue = Math.Max(1.0, allValues.Max());
            }

            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            
            var g = e.Graphics;
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            
            // Draw background
            var rect = new Rectangle(0, 0, Width, Height);
            using (var brush = new System.Drawing.SolidBrush(BackColor))
                g.FillRectangle(brush, rect);

            // Draw border
            using (var pen = new System.Drawing.Pen(System.Drawing.Color.FromArgb(100, 100, 100)))
                g.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);

            if (dataSeries.Count == 0) return;

            // Chart area with margins
            var margin = 40;
            var chartRect = new Rectangle(margin, margin, Width - 2 * margin, Height - 2 * margin);

            // Draw grid lines
            using (var gridPen = new System.Drawing.Pen(System.Drawing.Color.FromArgb(60, 60, 60)))
            {
                gridPen.DashStyle = System.Drawing.Drawing2D.DashStyle.Dot;
                
                // Horizontal grid lines
                for (int i = 0; i <= 5; i++)
                {
                    int y = chartRect.Top + (chartRect.Height * i / 5);
                    g.DrawLine(gridPen, chartRect.Left, y, chartRect.Right, y);
                }
                
                // Vertical grid lines
                for (int i = 0; i <= 10; i++)
                {
                    int x = chartRect.Left + (chartRect.Width * i / 10);
                    g.DrawLine(gridPen, x, chartRect.Top, x, chartRect.Bottom);
                }
            }

            // Draw data series
            foreach (var kvp in dataSeries)
            {
                var series = kvp.Value;
                var color = seriesColors[kvp.Key];
                
                if (series.Count < 2) continue;

                using (var pen = new System.Drawing.Pen(color, 2))
                {
                    var points = new List<System.Drawing.PointF>();
                    
                    for (int i = 0; i < series.Count; i++)
                    {
                        float x = chartRect.Left + (float)(chartRect.Width * i / (MaxDataPoints - 1));
                        float y = chartRect.Bottom - (float)(chartRect.Height * series[i] / maxValue);
                        points.Add(new System.Drawing.PointF(x, y));
                    }
                    
                    if (points.Count > 1)
                        g.DrawLines(pen, points.ToArray());
                }
            }

            // Draw axes labels
            using (var labelFont = new System.Drawing.Font("Segoe UI", 8))
            using (var labelBrush = new System.Drawing.SolidBrush(System.Drawing.Color.FromArgb(200, 200, 200)))
            {
                // Y-axis labels
                for (int i = 0; i <= 5; i++)
                {
                    var value = maxValue * i / 5;
                    var text = value >= 1000 ? $"{value/1000:F1}K" : $"{value:F0}";
                    var y = chartRect.Bottom - (chartRect.Height * i / 5);
                    g.DrawString(text, labelFont, labelBrush, 5, y - 8);
                }

                // Legend
                int legendY = 5;
                foreach (var kvp in seriesColors)
                {
                    using (var legendBrush = new System.Drawing.SolidBrush(kvp.Value))
                    {
                        g.FillRectangle(legendBrush, Width - 150, legendY, 12, 12);
                        g.DrawString(kvp.Key, labelFont, labelBrush, Width - 135, legendY);
                        legendY += 18;
                    }
                }
            }
        }
    }

    private class DevWrapper
    {
        public ICaptureDevice Device { get; }
        public DevWrapper(ICaptureDevice dev) { Device = dev; }
        public override string ToString() => Device.Description ?? Device.Name;
    }

    // Try to resolve a human-friendly interface alias (NetConnectionID) for netsh using the Npcap GUID
    private string? ResolveInterfaceAlias(ICaptureDevice? dev)
    {
        try
        {
            if (dev == null) return null;
            var m = Regex.Match(dev.Name ?? string.Empty, @"NPF_\{(?<g>[A-Fa-f0-9\-]{36})\}");
            if (!m.Success) return null;
            var guid = m.Groups["g"].Value;

            using var searcher = new ManagementObjectSearcher("SELECT NetConnectionID, GUID FROM Win32_NetworkAdapter WHERE GUID IS NOT NULL");
            foreach (ManagementObject mo in searcher.Get())
            {
                if ((mo["GUID"]?.ToString() ?? "").Equals(guid, StringComparison.OrdinalIgnoreCase))
                    return mo["NetConnectionID"]?.ToString();
            }
        }
        catch { }
        return null;
    }
}