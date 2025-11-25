# SelfishNet Pro - Windows Application

## Quick Start (Simple Method)

### Option 1: Run with Batch File (Easiest)

1. **Right-click** on `run_selfishnet_pro.bat`
2. Select **"Run as administrator"**
3. The application will start automatically

This batch file checks for admin rights and launches the Python application.

---

## Build Standalone Executable (Advanced)

If you want to create a `.exe` file that doesn't require Python:

### Step 1: Install PyInstaller

```bash
pip install pyinstaller
```

### Step 2: Build the Executable

```bash
python build_exe.py
```

### Step 3: Run Your Executable

1. Navigate to `dist\` folder
2. **Right-click** `SelfishNetPro.exe`
3. Select **"Run as administrator"**

---

## Create Desktop Shortcut

### For Batch File:

1. Right-click `run_selfishnet_pro.bat`
2. Select "Send to" → "Desktop (create shortcut)"
3. Right-click the shortcut on desktop
4. Select "Properties"
5. Click "Advanced" button
6. Check "Run as administrator"
7. Click OK twice

### For Executable:

1. Right-click `SelfishNetPro.exe` (in dist folder)
2. Select "Create shortcut"
3. Move shortcut to Desktop
4. Right-click shortcut → Properties
5. Click "Advanced"
6. Check "Run as administrator"
7. Click OK twice

---

## Adding Custom Icon (Optional)

1. Download or create a network icon (`.ico` file)
2. Save it as `network.ico` in the project folder
3. For batch file shortcut:
   - Right-click shortcut → Properties
   - Click "Change Icon"
   - Browse to your `network.ico`
4. For executable:
   - Edit `build_exe.py`
   - Change `--icon=NONE` to `--icon=network.ico`
   - Run `python build_exe.py` again

---

## System Requirements

- **Windows 10/11**
- **Administrator privileges** (required for network manipulation)
- **Python 3.8+** (if running .py or .bat)
- **Npcap** (already installed if app is working)

---

## Troubleshooting

### "Python not found"

- Make sure Python is installed
- Add Python to PATH during installation

### "Access Denied"

- You must run as Administrator
- Right-click and select "Run as administrator"

### Windows Defender Flags Executable

- This is normal for network tools
- Click "More info" → "Run anyway"
- Or add exception in Windows Security

### Blocking Doesn't Work

- Ensure running as Administrator
- Check Windows Firewall isn't blocking Scapy
- Verify Npcap is installed properly

---

## Distribution

To share with others:

### Method 1: Share Source Code

Share the entire folder with:

- `selfishnet_pro.py`
- `run_selfishnet_pro.bat`
- `requirements.txt`

They need to:

1. Install Python
2. Run: `pip install -r requirements.txt`
3. Run batch file as administrator

### Method 2: Share Executable

1. Build using `python build_exe.py`
2. Share the `SelfishNetPro.exe` from `dist` folder
3. Recipients need:
   - Npcap installed
   - Run as Administrator

---

## Features

✅ Fast network scanning (1 second)
✅ Device blocking via ARP spoofing
✅ Real-time traffic monitoring
✅ Speed limit controls
✅ Professional dark UI
✅ Block/Unblock all devices
✅ Device information viewer

---

## Notes

- Always run with **Administrator privileges**
- Unblock devices before closing the app
- ARP spoofing is for network management on your own network
- Use responsibly and legally
