#!/usr/bin/env python3
"""
Network Interface Checker
Lists all available network interfaces with details
"""

from scapy.all import get_if_list, get_if_addr, get_if_hwaddr, conf
import sys

def check_interfaces():
    """Check and display all available network interfaces"""
    print("🌐 Network Interface Checker")
    print("="*60)
    
    try:
        # Get all available interfaces
        interfaces = get_if_list()
        
        if not interfaces:
            print("❌ No network interfaces found!")
            return
        
        print(f"📡 Found {len(interfaces)} network interfaces:\n")
        
        for i, iface in enumerate(interfaces, 1):
            print(f"{i:2d}. Interface: {iface}")
            
            # Try to get IP address
            try:
                ip_addr = get_if_addr(iface)
                print(f"    IP Address: {ip_addr if ip_addr != '0.0.0.0' else 'No IP assigned'}")
            except Exception:
                print(f"    IP Address: Unable to determine")
            
            # Try to get MAC address
            try:
                mac_addr = get_if_hwaddr(iface)
                print(f"    MAC Address: {mac_addr if mac_addr else 'No MAC address'}")
            except Exception:
                print(f"    MAC Address: Unable to determine")
            
            # Determine interface type
            iface_type = "Unknown"
            if "loopback" in iface.lower():
                iface_type = "Loopback"
            elif "ethernet" in iface.lower() or "eth" in iface.lower():
                iface_type = "Ethernet"
            elif "wifi" in iface.lower() or "wlan" in iface.lower():
                iface_type = "Wi-Fi"
            elif "vpn" in iface.lower():
                iface_type = "VPN"
            
            print(f"    Type: {iface_type}")
            
            # Check if it's the default interface
            try:
                if iface == conf.iface:
                    print(f"    Status: ⭐ Default interface")
                else:
                    print(f"    Status: Available")
            except:
                print(f"    Status: Available")
            
            print()
        
        # Show current default
        try:
            print(f"🔧 Current default interface: {conf.iface}")
        except:
            print(f"🔧 Current default interface: Not determined")
        
        print("\n💡 Usage examples:")
        print(f'   python traffic.py "{interfaces[0]}"     # Use first interface')
        if len(interfaces) > 1:
            print(f'   python traffic.py "{interfaces[1]}"     # Use second interface')
        print(f'   python traffic.py "{interfaces[0]}" 60  # Capture for 60 seconds')
        
    except Exception as e:
        print(f"❌ Error checking interfaces: {e}")

def main():
    """Main function"""
    if len(sys.argv) > 1 and sys.argv[1] in ['-h', '--help']:
        print("Network Interface Checker")
        print("Usage: python check_interfaces.py")
        print("Lists all available network interfaces for packet capture")
        return
    
    check_interfaces()

if __name__ == "__main__":
    main()
