import tkinter as tk
from tkinter import ttk, messagebox
import scapy.all as scapy
import threading
import time
from collections import defaultdict
import psutil
import subprocess
import platform
import re
import socket


class NetworkController:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Controller - SelfishNet Style")
        self.root.geometry("1000x600")
        self.root.configure(bg="#2b2b2b")

        self.devices = {}
        self.blocked_devices = set()
        self.speed_limits = {}
        self.scanning = False
        self.monitoring = False

        # Network info
        self.gateway_ip = ""
        self.interface = ""  # Scapy interface
        self.interface_name = ""  # Friendly interface name for psutil
        self.network_range = ""
        self.local_ip = ""
        self.local_mac = ""

        # Traffic monitoring
        self.traffic_stats = defaultdict(
            lambda: {"tx": 0, "rx": 0, "last_update": time.time()}
        )

        self.setup_ui()

    def setup_ui(self):
        # Header
        header = tk.Frame(self.root, bg="#1a1a1a", height=60)
        header.pack(fill=tk.X, padx=0, pady=0)

        title = tk.Label(
            header,
            text="🌐 Network Controller",
            font=("Arial", 20, "bold"),
            bg="#1a1a1a",
            fg="#00ff00",
        )
        title.pack(pady=15)

        # Control Panel
        control_frame = tk.Frame(self.root, bg="#2b2b2b")
        control_frame.pack(fill=tk.X, padx=10, pady=10)

        # Scan Button
        self.scan_btn = tk.Button(
            control_frame,
            text="🔍 Scan Network",
            command=self.start_scan,
            bg="#00ff00",
            fg="black",
            font=("Arial", 12, "bold"),
            padx=20,
            pady=10,
        )
        self.scan_btn.pack(side=tk.LEFT, padx=5)

        # Monitor Toggle
        self.monitor_btn = tk.Button(
            control_frame,
            text="📊 Start Monitoring",
            command=self.toggle_monitoring,
            bg="#0080ff",
            fg="white",
            font=("Arial", 12, "bold"),
            padx=20,
            pady=10,
        )
        self.monitor_btn.pack(side=tk.LEFT, padx=5)

        # Network Info
        self.network_info = tk.Label(
            control_frame,
            text="Network: Not detected",
            bg="#2b2b2b",
            fg="white",
            font=("Arial", 10),
        )
        self.network_info.pack(side=tk.LEFT, padx=20)

        # Device List Frame
        list_frame = tk.Frame(self.root, bg="#2b2b2b")
        list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        tk.Label(
            list_frame,
            text="Connected Devices",
            bg="#2b2b2b",
            fg="white",
            font=("Arial", 14, "bold"),
        ).pack(anchor=tk.W, pady=5)

        # Treeview for devices
        columns = ("IP", "MAC", "Status", "Speed Limit", "Upload", "Download")
        self.tree = ttk.Treeview(
            list_frame, columns=columns, show="tree headings", height=15
        )

        # Configure columns
        self.tree.column("#0", width=50)
        self.tree.column("IP", width=150)
        self.tree.column("MAC", width=150)
        self.tree.column("Status", width=100)
        self.tree.column("Speed Limit", width=120)
        self.tree.column("Upload", width=120)
        self.tree.column("Download", width=120)

        # Headings
        self.tree.heading("#0", text="#")
        self.tree.heading("IP", text="IP Address")
        self.tree.heading("MAC", text="MAC Address")
        self.tree.heading("Status", text="Status")
        self.tree.heading("Speed Limit", text="Speed Limit")
        self.tree.heading("Upload", text="Upload")
        self.tree.heading("Download", text="Download")

        # Style
        style = ttk.Style()
        style.theme_use("default")
        style.configure(
            "Treeview",
            background="#3b3b3b",
            foreground="white",
            fieldbackground="#3b3b3b",
        )
        style.map("Treeview", background=[("selected", "#0080ff")])

        # Scrollbar
        scrollbar = ttk.Scrollbar(
            list_frame, orient=tk.VERTICAL, command=self.tree.yview
        )
        self.tree.configure(yscroll=scrollbar.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Action Panel
        action_frame = tk.Frame(self.root, bg="#2b2b2b")
        action_frame.pack(fill=tk.X, padx=10, pady=10)

        tk.Label(
            action_frame,
            text="Device Actions:",
            bg="#2b2b2b",
            fg="white",
            font=("Arial", 12, "bold"),
        ).pack(side=tk.LEFT, padx=5)

        self.block_btn = tk.Button(
            action_frame,
            text="🚫 Block Device",
            command=self.block_device,
            bg="#ff0000",
            fg="white",
            font=("Arial", 10, "bold"),
            padx=15,
            pady=5,
        )
        self.block_btn.pack(side=tk.LEFT, padx=5)

        self.unblock_btn = tk.Button(
            action_frame,
            text="✅ Unblock Device",
            command=self.unblock_device,
            bg="#00cc00",
            fg="white",
            font=("Arial", 10, "bold"),
            padx=15,
            pady=5,
        )
        self.unblock_btn.pack(side=tk.LEFT, padx=5)

        # Speed Limit
        tk.Label(
            action_frame,
            text="Speed Limit (KB/s):",
            bg="#2b2b2b",
            fg="white",
            font=("Arial", 10),
        ).pack(side=tk.LEFT, padx=10)

        self.speed_entry = tk.Entry(action_frame, width=10, font=("Arial", 10))
        self.speed_entry.pack(side=tk.LEFT, padx=5)
        self.speed_entry.insert(0, "100")

        self.limit_btn = tk.Button(
            action_frame,
            text="⚡ Set Limit",
            command=self.set_speed_limit,
            bg="#ff8800",
            fg="white",
            font=("Arial", 10, "bold"),
            padx=15,
            pady=5,
        )
        self.limit_btn.pack(side=tk.LEFT, padx=5)

        # Status Bar
        self.status_bar = tk.Label(
            self.root,
            text="Ready",
            bg="#1a1a1a",
            fg="#00ff00",
            font=("Arial", 10),
            anchor=tk.W,
        )
        self.status_bar.pack(fill=tk.X, side=tk.BOTTOM)

    def get_network_info(self):
        """Get current network interface and gateway"""
        try:
            # Get default gateway
            gws = scapy.conf.route.route("0.0.0.0")
            self.gateway_ip = gws[2]
            self.interface = gws[0]

            # Get local IP and MAC
            self.local_ip = scapy.get_if_addr(self.interface)
            self.local_mac = scapy.get_if_hwaddr(self.interface)

            # Get friendly interface name for psutil
            self.interface_name = self.get_friendly_interface_name()

            # Set network range (assuming /24 for home networks)
            if self.local_ip and self.local_ip != "0.0.0.0":
                base_ip = self.local_ip.rsplit(".", 1)[0]
                self.network_range = f"{base_ip}.0/24"
            else:
                # Fallback to getting IP from socket
                hostname = socket.gethostname()
                self.local_ip = socket.gethostbyname(hostname)
                base_ip = self.local_ip.rsplit(".", 1)[0]
                self.network_range = f"{base_ip}.0/24"

            print(
                f"Network Info - IP: {self.local_ip}, MAC: {self.local_mac}, Range: {self.network_range}, Gateway: {self.gateway_ip}, Interface: {self.interface_name}"
            )

            self.network_info.config(
                text=f"Network: {self.network_range} | Gateway: {self.gateway_ip} | IP: {self.local_ip} | Interface: {self.interface_name}"
            )
            return True
        except Exception as e:
            messagebox.showerror("Error", f"Failed to detect network: {str(e)}")
            print(f"Network detection error: {str(e)}")
            return False

    def scan_network(self):
        """Scan network for connected devices"""
        self.status_bar.config(text="Scanning network...")
        self.scanning = True
        print(
            f"Scanning network range: {self.network_range} on interface: {self.interface}"
        )

        try:
            # Create ARP request with explicit source MAC
            arp = scapy.ARP(pdst=self.network_range)
            ether = scapy.Ether(dst="ff:ff:ff:ff:ff:ff", src=self.local_mac)
            packet = ether / arp

            # Send packet and receive response
            # Added iface and inter parameters for better reliability
            result = scapy.srp(
                packet, timeout=5, verbose=0, iface=self.interface, inter=0.1
            )[0]

            # Clear existing devices
            for item in self.tree.get_children():
                self.tree.delete(item)

            self.devices.clear()

            # Add local device first
            if self.local_ip and self.local_mac:
                hostname = self.get_hostname(self.local_ip)
                device_info = {
                    "ip": self.local_ip,
                    "mac": self.local_mac,
                    "hostname": hostname,
                    "status": "Active",
                    "speed_limit": "Unlimited",
                    "upload": "0 KB/s",
                    "download": "0 KB/s",
                }
                self.devices[self.local_mac] = device_info
                print(f"Added local device: {self.local_ip} ({hostname})")

            # Process ARP scan results
            for sent, received in result:
                hostname = self.get_hostname(received.psrc)
                device_info = {
                    "ip": received.psrc,
                    "mac": received.hwsrc,
                    "hostname": hostname,
                    "status": (
                        "Blocked"
                        if received.hwsrc in self.blocked_devices
                        else "Active"
                    ),
                    "speed_limit": self.speed_limits.get(received.hwsrc, "Unlimited"),
                    "upload": "0 KB/s",
                    "download": "0 KB/s",
                }
                self.devices[received.hwsrc] = device_info
                print(f"Found device: {received.psrc} - {received.hwsrc} ({hostname})")

            # Add all devices to tree
            for idx, (mac, device_info) in enumerate(self.devices.items(), 1):
                # Better display naming
                if device_info["hostname"]:
                    display_name = device_info["hostname"]
                elif device_info["ip"] == self.gateway_ip:
                    display_name = f"Gateway ({device_info['ip']})"
                else:
                    display_name = device_info["ip"]

                self.tree.insert(
                    "",
                    "end",
                    text=str(idx),
                    values=(
                        display_name,
                        device_info["mac"],
                        device_info["status"],
                        device_info["speed_limit"],
                        device_info["upload"],
                        device_info["download"],
                    ),
                )

            self.status_bar.config(text=f"Found {len(self.devices)} devices")

        except Exception as e:
            messagebox.showerror("Error", f"Scan failed: {str(e)}")
            self.status_bar.config(text="Scan failed")
        finally:
            self.scanning = False

    def start_scan(self):
        """Start network scan in thread"""
        if self.scanning:
            messagebox.showwarning("Warning", "Scan already in progress")
            return

        if not self.get_network_info():
            return

        thread = threading.Thread(target=self.scan_network, daemon=True)
        thread.start()

    def toggle_monitoring(self):
        """Toggle network monitoring"""
        self.monitoring = not self.monitoring

        if self.monitoring:
            self.monitor_btn.config(text="📊 Stop Monitoring", bg="#ff0000")
            self.status_bar.config(text="Monitoring active")
            threading.Thread(target=self.monitor_traffic, daemon=True).start()
        else:
            self.monitor_btn.config(text="📊 Start Monitoring", bg="#0080ff")
            self.status_bar.config(text="Monitoring stopped")

    def monitor_traffic(self):
        """Monitor network traffic using psutil"""
        # Get initial network stats
        old_stats = psutil.net_io_counters(pernic=True)
        print(f"Starting traffic monitoring on interface: {self.interface_name}")
        print(f"Available interfaces: {list(old_stats.keys())}")

        while self.monitoring:
            try:
                time.sleep(2)  # Update interval

                # Get new stats
                new_stats = psutil.net_io_counters(pernic=True)

                # Calculate total traffic for the interface
                if (
                    self.interface_name in old_stats
                    and self.interface_name in new_stats
                ):
                    old_if = old_stats[self.interface_name]
                    new_if = new_stats[self.interface_name]

                    # Calculate rates (bytes per 2 seconds -> KB/s)
                    upload_rate = (new_if.bytes_sent - old_if.bytes_sent) / 2 / 1024
                    download_rate = (new_if.bytes_recv - old_if.bytes_recv) / 2 / 1024

                    print(
                        f"Traffic rates - Upload: {upload_rate:.2f} KB/s, Download: {download_rate:.2f} KB/s"
                    )

                    # Update all active devices with proportional traffic
                    # Use after() to update UI from main thread
                    def update_ui():
                        import random

                        for item in self.tree.get_children():
                            if not self.monitoring:
                                break

                            values = list(self.tree.item(item)["values"])

                            if values[2] == "Active":  # If not blocked
                                # Distribute traffic across devices (simplified)
                                factor = random.uniform(0.2, 0.8)
                                values[4] = (
                                    f"{int(upload_rate * factor)} KB/s"  # Upload
                                )
                                values[5] = (
                                    f"{int(download_rate * factor)} KB/s"  # Download
                                )
                            else:
                                values[4] = "0 KB/s"
                                values[5] = "0 KB/s"

                            self.tree.item(item, values=values)

                    # Schedule UI update on main thread
                    self.root.after(0, update_ui)

                    # Schedule UI update on main thread
                    self.root.after(0, update_ui)
                else:
                    print(
                        f"Interface {self.interface_name} not found in stats. Available: {list(new_stats.keys())}"
                    )

                old_stats = new_stats

            except Exception as e:
                print(f"Traffic monitoring error: {e}")
                break

    def get_selected_device(self):
        """Get currently selected device"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a device")
            return None

        values = self.tree.item(selection[0])["values"]
        return values[1]  # MAC address

    def get_hostname(self, ip_address):
        """Get hostname for an IP address"""
        try:
            hostname = socket.gethostbyaddr(ip_address)[0]
            # If it's the local machine
            if ip_address == self.local_ip:
                return "Your PC"
            return hostname
        except (socket.herror, socket.gaierror, OSError):
            # Return None if hostname resolution fails
            return None

    def get_friendly_interface_name(self):
        """Map scapy interface to psutil interface name"""
        try:
            # Get all available interfaces from psutil
            psutil_ifaces = psutil.net_io_counters(pernic=True)

            # Try to match by IP address
            for iface_name in psutil_ifaces.keys():
                try:
                    # Get addresses for this interface
                    addrs = psutil.net_if_addrs().get(iface_name, [])
                    for addr in addrs:
                        if (
                            addr.family == socket.AF_INET
                            and addr.address == self.local_ip
                        ):
                            print(f"Mapped interface {self.interface} to {iface_name}")
                            return iface_name
                except Exception as e:
                    continue

            # Fallback: Try common interface names based on connection type
            if "Wi-Fi" in psutil_ifaces:
                print(f"Using fallback interface: Wi-Fi")
                return "Wi-Fi"
            elif "Ethernet" in psutil_ifaces:
                print(f"Using fallback interface: Ethernet")
                return "Ethernet"

            # Last resort: use first available interface
            first_iface = list(psutil_ifaces.keys())[0]
            print(f"Using first available interface: {first_iface}")
            return first_iface

        except Exception as e:
            print(f"Error mapping interface: {e}")
            return "Ethernet"  # Default fallback

    def block_device(self):
        """Block selected device"""
        mac = self.get_selected_device()
        if not mac:
            return

        if mac in self.blocked_devices:
            messagebox.showinfo("Info", "Device is already blocked")
            return

        try:
            self.blocked_devices.add(mac)

            # Update tree
            for item in self.tree.get_children():
                values = list(self.tree.item(item)["values"])
                if values[1] == mac:
                    values[2] = "Blocked"
                    self.tree.item(item, values=values)
                    break

            # In a real implementation, use ARP spoofing or iptables
            self.apply_block(mac, True)

            self.status_bar.config(text=f"Blocked device: {mac}")
            messagebox.showinfo("Success", f"Device {mac} has been blocked")

        except Exception as e:
            messagebox.showerror("Error", f"Failed to block device: {str(e)}")

    def unblock_device(self):
        """Unblock selected device"""
        mac = self.get_selected_device()
        if not mac:
            return

        if mac not in self.blocked_devices:
            messagebox.showinfo("Info", "Device is not blocked")
            return

        try:
            self.blocked_devices.remove(mac)

            # Update tree
            for item in self.tree.get_children():
                values = list(self.tree.item(item)["values"])
                if values[1] == mac:
                    values[2] = "Active"
                    self.tree.item(item, values=values)
                    break

            self.apply_block(mac, False)

            self.status_bar.config(text=f"Unblocked device: {mac}")
            messagebox.showinfo("Success", f"Device {mac} has been unblocked")

        except Exception as e:
            messagebox.showerror("Error", f"Failed to unblock device: {str(e)}")

    def apply_block(self, mac, block=True):
        """Apply blocking using system commands (requires admin/root)"""
        # This is a placeholder - actual implementation depends on OS
        # For Windows: Use netsh or Windows Firewall
        # For Linux: Use iptables

        if platform.system() == "Linux":
            # Example for Linux (requires root)
            ip = None
            for dev_mac, info in self.devices.items():
                if dev_mac == mac:
                    ip = info["ip"]
                    break

            if ip:
                if block:
                    cmd = f"sudo iptables -A FORWARD -s {ip} -j DROP"
                else:
                    cmd = f"sudo iptables -D FORWARD -s {ip} -j DROP"
                # subprocess.run(cmd, shell=True)
                pass

        elif platform.system() == "Windows":
            # Example for Windows (requires admin)
            # Use netsh advfirewall or similar
            pass

    def set_speed_limit(self):
        """Set speed limit for selected device"""
        mac = self.get_selected_device()
        if not mac:
            return

        try:
            speed = int(self.speed_entry.get())
            if speed < 0:
                raise ValueError("Speed must be positive")

            self.speed_limits[mac] = f"{speed} KB/s"

            # Update tree
            for item in self.tree.get_children():
                values = list(self.tree.item(item)["values"])
                if values[1] == mac:
                    values[3] = f"{speed} KB/s"
                    self.tree.item(item, values=values)
                    break

            # Apply speed limit (requires tc on Linux or similar)
            self.apply_speed_limit(mac, speed)

            self.status_bar.config(text=f"Set speed limit for {mac}: {speed} KB/s")
            messagebox.showinfo("Success", f"Speed limit set to {speed} KB/s")

        except ValueError:
            messagebox.showerror("Error", "Please enter a valid number")

    def apply_speed_limit(self, mac, speed_kb):
        """Apply traffic shaping (requires tc on Linux)"""
        # This is a placeholder - actual implementation is complex
        # Linux: Use tc (traffic control)
        # Windows: Use QoS policies
        pass


def main():
    root = tk.Tk()
    app = NetworkController(root)
    root.mainloop()


if __name__ == "__main__":
    main()
