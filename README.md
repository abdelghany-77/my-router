# Network Controller - SelfishNet Style

A Python-based network management application that allows you to control network traffic, monitor connected devices, and manage bandwidth allocation.

## Features

- 🔍 **Network Scanning**: Automatically discover all devices connected to your network
- 🚫 **Device Blocking**: Block/unblock specific devices from accessing the internet
- ⚡ **Speed Limiting**: Control bandwidth allocation for individual devices
- 📊 **Traffic Monitoring**: Real-time monitoring of upload/download speeds
- 🎨 **Modern GUI**: Clean, dark-themed interface

## Requirements

- Python 3.7+
- Administrator/Root privileges (for network manipulation)
- Windows or Linux operating system

## Installation

1. **Install Python dependencies**:
```bash
pip install -r requirements.txt
```

2. **For Linux users**, install additional tools:
```bash
sudo apt-get install python3-dev libpcap-dev
```

3. **For Windows users**, install Npcap:
   - Download from: https://npcap.com/#download
   - Install with "WinPcap API-compatible mode" enabled

## Usage

### Running the Application

**On Windows** (as Administrator):
```bash
python network_controller.py
```

**On Linux** (as root):
```bash
sudo python3 network_controller.py
```

### How to Use

1. **Scan Network**: Click "🔍 Scan Network" to discover all connected devices
2. **Monitor Traffic**: Click "📊 Start Monitoring" to see real-time traffic
3. **Block Device**: Select a device and click "🚫 Block Device"
4. **Set Speed Limit**: 
   - Select a device
   - Enter speed limit in KB/s
   - Click "⚡ Set Limit"

## Important Notes

### ⚠️ Administrator/Root Required

This application requires elevated privileges to:
- Scan network using ARP requests
- Block devices using firewall rules
- Control traffic shaping

### ⚠️ Legal Notice

**USE RESPONSIBLY**: Only use this tool on networks you own or have explicit permission to manage. Unauthorized network manipulation may be illegal in your jurisdiction.

### Platform-Specific Implementation

The current version provides the GUI and basic scanning functionality. For full blocking and speed limiting features:

**Linux** (requires root):
- Blocking uses `iptables`
- Speed limiting uses `tc` (traffic control)

**Windows** (requires admin):
- Blocking uses Windows Firewall API
- Speed limiting uses QoS policies

## Advanced Configuration

### Linux: Enable IP Forwarding

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

### Linux: Install Traffic Control

```bash
sudo apt-get install iproute2
```

## Troubleshooting

**"Permission denied" error**:
- Make sure you're running as Administrator (Windows) or root (Linux)

**No devices found**:
- Check your network connection
- Verify firewall isn't blocking ARP packets
- Try adjusting the scan timeout

**Blocking doesn't work**:
- Ensure you have iptables (Linux) or firewall access (Windows)
- Check that IP forwarding is enabled

## Architecture

```
network_controller.py
├── NetworkController (Main Class)
│   ├── UI Setup
│   ├── Network Scanning (Scapy)
│   ├── Device Management
│   ├── Traffic Monitoring
│   └── Bandwidth Control
```

## Features in Detail

### 1. Network Scanning
- Uses ARP protocol to discover devices
- Identifies IP and MAC addresses
- Auto-detects gateway and network range

### 2. Device Blocking
- Implements ARP spoofing (advanced mode)
- Uses firewall rules (simple mode)
- Instant block/unblock capability

### 3. Speed Limiting
- Per-device bandwidth allocation
- Upload and download control
- Real-time limit adjustment

### 4. Traffic Monitoring
- Live upload/download speed display
- Historical data tracking
- Per-device statistics

## Security Considerations

- All network operations are performed locally
- No data is sent to external servers
- Blocking is reversible
- Admin privileges are required for safety

## Future Enhancements

- [ ] Save/load device profiles
- [ ] Schedule-based rules
- [ ] Advanced packet inspection
- [ ] Web-based interface
- [ ] Multi-network support
- [ ] Traffic logging and analytics

## License

MIT License - Use at your own risk

## Contributing

Feel free to submit issues and enhancement requests!

## Disclaimer

This tool is for educational and legitimate network management purposes only. The developers are not responsible for any misuse or damage caused by this software.