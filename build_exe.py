"""
SelfishNet Pro - Executable Builder
Creates a standalone Windows executable using PyInstaller
"""

import subprocess
import sys
import os


def install_pyinstaller():
    """Install PyInstaller if not already installed"""
    print("Installing PyInstaller...")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])


def build_executable():
    """Build the Windows executable"""
    print("\nBuilding SelfishNet Pro executable...")

    cmd = [
        "pyinstaller",
        "--name=SelfishNetPro",
        "--onefile",
        "--windowed",
        "--icon=NONE",
        "--add-data=requirements.txt;.",
        "--hidden-import=scapy.layers.l2",
        "--hidden-import=scapy.layers.inet",
        "--collect-all=scapy",
        "selfishnet_pro.py",
    ]

    try:
        subprocess.check_call(cmd)
        print("\n" + "=" * 60)
        print("✅ Build successful!")
        print("=" * 60)
        print("\nYour executable is located at:")
        print("  dist\\SelfishNetPro.exe")
        print("\nIMPORTANT:")
        print("  - Right-click the .exe file")
        print("  - Select 'Run as administrator'")
        print("  - This is required for network manipulation")
        print("\nNote: Windows Defender may flag it. This is normal for")
        print("      network tools. Add an exception if needed.")
        print("=" * 60)
    except subprocess.CalledProcessError as e:
        print(f"\n❌ Build failed: {e}")
        return False

    return True


if __name__ == "__main__":
    print("=" * 60)
    print("SelfishNet Pro - Windows Executable Builder")
    print("=" * 60)

    # Check if PyInstaller is installed
    try:
        import PyInstaller

        print("✅ PyInstaller is already installed")
    except ImportError:
        print("PyInstaller not found. Installing...")
        try:
            install_pyinstaller()
        except Exception as e:
            print(f"❌ Failed to install PyInstaller: {e}")
            print("\nPlease install manually:")
            print("  pip install pyinstaller")
            sys.exit(1)

    # Build the executable
    if build_executable():
        print("\n🎉 Done! You can now distribute SelfishNetPro.exe")
    else:
        sys.exit(1)
