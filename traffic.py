import scapy.all as scapy
from scapy.all import sniff, IP, TCP, UDP, ICMP, Ether, get_if_list, Raw
import threading
import time
from collections import defaultdict, Counter
from datetime import datetime, timedelta
import math
import os
import json
from typing import Dict, Set, List, Tuple, Any
import sys
import hashlib
import struct

class DetailedTrafficCapturer:
    def __init__(self, interface: str = "Ethernet", capture_duration: int = 30):
        self.interface = interface
        self.capture_duration = capture_duration
        self.captured_packets = []
        self.running = False
        self.start_time = None
        self.packet_count = 0
        
    def extract_ethernet_details(self, packet) -> Dict[str, Any]:
        """Extract Ethernet layer details"""
        if not packet.haslayer(Ether):
            return {}
        
        eth = packet[Ether]
        return {
            'src_mac': str(eth.src),
            'dst_mac': str(eth.dst),
            'ethertype': hex(eth.type),
            'ethertype_name': str(eth.sprintf('%Ether.type%'))
        }
    
    def extract_ip_details(self, packet) -> Dict[str, Any]:
        """Extract comprehensive IP layer details"""
        if not packet.haslayer(IP):
            return {}
        
        ip = packet[IP]
        
        # Decode flags
        flags_dict = {
            'reserved': bool(ip.flags & 0x4),
            'dont_fragment': bool(ip.flags & 0x2),
            'more_fragments': bool(ip.flags & 0x1)
        }
        
        # Calculate header length in bytes
        ihl_bytes = (ip.ihl or 5) * 4
        
        # Options (if present)
        options = []
        if ihl_bytes > 20:  # Standard IP header is 20 bytes
            # Extract options if available
            try:
                options_data = bytes(packet)[14+20:14+ihl_bytes]  # After Ethernet + basic IP header
                options = [hex(b) for b in options_data]
            except:
                pass
        
        return {
            'version': ip.version,
            'header_length': ip.ihl,
            'header_length_bytes': ihl_bytes,
            'type_of_service': ip.tos,
            'tos_precedence': (ip.tos >> 5) & 0x7,
            'tos_delay': bool(ip.tos & 0x10),
            'tos_throughput': bool(ip.tos & 0x8),
            'tos_reliability': bool(ip.tos & 0x4),
            'total_length': ip.len,
            'identification': ip.id,
            'flags': int(ip.flags) if hasattr(ip.flags, '__int__') else ip.flags,
            'flags_detail': flags_dict,
            'fragment_offset': ip.frag,
            'time_to_live': ip.ttl,
            'protocol': ip.proto,
            'protocol_name': str(ip.sprintf('%IP.proto%')),
            'header_checksum': ip.chksum,
            'src_ip': str(ip.src),
            'dst_ip': str(ip.dst),
            'options': options,
            'payload_length': len(ip.payload) if ip.payload else 0
        }
    
    def extract_tcp_details(self, packet) -> Dict[str, Any]:
        """Extract comprehensive TCP layer details"""
        if not packet.haslayer(TCP):
            return {}
        
        tcp = packet[TCP]
        
        # TCP Flags detailed breakdown - handle FlagValue properly
        try:
            flags = int(tcp.flags)  # Convert FlagValue to int
        except:
            flags = 0  # Fallback if conversion fails
            
        flags_dict = {
            'FIN': bool(flags & 0x01),
            'SYN': bool(flags & 0x02),
            'RST': bool(flags & 0x04),
            'PSH': bool(flags & 0x08),
            'ACK': bool(flags & 0x10),
            'URG': bool(flags & 0x20),
            'ECE': bool(flags & 0x40),
            'CWR': bool(flags & 0x80)
        }
        
        # Calculate header length in bytes - handle potential None values
        try:
            dataofs_bytes = (tcp.dataofs or 5) * 4
        except:
            dataofs_bytes = 20  # Default TCP header size
        
        # Extract TCP options if present
        tcp_options = []
        if dataofs_bytes > 20:  # Standard TCP header is 20 bytes
            try:
                # TCP options parsing
                if hasattr(tcp, 'options') and tcp.options:
                    for option in tcp.options:
                        if isinstance(option, tuple):
                            opt_name, opt_value = option
                            tcp_options.append({
                                'name': str(opt_name),
                                'value': str(opt_value) if opt_value is not None else None
                            })
                        else:
                            tcp_options.append({'name': str(option), 'value': None})
            except:
                pass
        
        # Window scaling calculation
        window_scale_factor = 1
        for opt in tcp_options:
            if opt.get('name') == 'WScale':
                try:
                    window_scale_factor = 2 ** int(opt.get('value', 0))
                except:
                    pass
        
        effective_window = tcp.window * window_scale_factor
        
        # Connection state inference
        connection_state = 'UNKNOWN'
        if flags_dict['SYN'] and not flags_dict['ACK']:
            connection_state = 'SYN_SENT'
        elif flags_dict['SYN'] and flags_dict['ACK']:
            connection_state = 'SYN_ACK'
        elif flags_dict['ACK'] and not any([flags_dict['SYN'], flags_dict['FIN'], flags_dict['RST']]):
            connection_state = 'ESTABLISHED'
        elif flags_dict['FIN']:
            connection_state = 'FIN_WAIT'
        elif flags_dict['RST']:
            connection_state = 'RESET'
        
        return {
            'src_port': tcp.sport,
            'dst_port': tcp.dport,
            'sequence_number': tcp.seq,
            'acknowledgment_number': tcp.ack,
            'data_offset': tcp.dataofs,
            'data_offset_bytes': dataofs_bytes,
            'reserved': getattr(tcp, 'reserved', 0),
            'flags': flags,
            'flags_hex': hex(flags),
            'flags_binary': bin(flags),
            'flags_detail': flags_dict,
            'active_flags': [flag for flag, active in flags_dict.items() if active],
            'window_size': tcp.window,
            'window_scale_factor': window_scale_factor,
            'effective_window_size': effective_window,
            'checksum': tcp.chksum,
            'urgent_pointer': tcp.urgptr,
            'options': tcp_options,
            'options_count': len(tcp_options),
            'connection_state': connection_state,
            'header_length': dataofs_bytes,
            'payload_length': len(tcp.payload) if tcp.payload else 0,
            'is_retransmission': False  # Would need sequence tracking for accurate detection
        }
    
    def extract_payload_details(self, packet) -> Dict[str, Any]:
        """Extract payload details"""
        payload_info = {
            'has_payload': False,
            'payload_size': 0,
            'payload_hex': None,
            'payload_ascii': None,
            'payload_entropy': 0.0,
            'payload_hash_md5': None,
            'payload_hash_sha1': None,
            'printable_chars': 0,
            'binary_chars': 0,
            'payload_preview': None
        }
        
        if packet.haslayer(Raw):
            payload_data = packet[Raw].load
            payload_info.update({
                'has_payload': True,
                'payload_size': len(payload_data),
                'payload_hex': payload_data.hex(),
                'payload_hash_md5': hashlib.md5(payload_data).hexdigest(),
                'payload_hash_sha1': hashlib.sha1(payload_data).hexdigest(),
                'payload_preview': str(payload_data[:100]) + '...' if len(payload_data) > 100 else str(payload_data)
            })
            
            # ASCII representation
            try:
                ascii_repr = payload_data.decode('ascii', errors='replace')
                payload_info['payload_ascii'] = ascii_repr[:200] + '...' if len(ascii_repr) > 200 else ascii_repr
                payload_info['printable_chars'] = sum(1 for c in ascii_repr if c.isprintable())
                payload_info['binary_chars'] = len(payload_data) - payload_info['printable_chars']
            except:
                payload_info['payload_ascii'] = '[Binary data]'
            
            # Calculate entropy
            if payload_data:
                byte_counts = Counter(payload_data)
                entropy = 0.0
                for count in byte_counts.values():
                    prob = count / len(payload_data)
                    if prob > 0:
                        entropy -= prob * math.log2(prob)
                payload_info['payload_entropy'] = round(entropy, 4)
        
        return payload_info
    
    def extract_timing_details(self, packet) -> Dict[str, Any]:
        """Extract timing information"""
        current_time = datetime.now()
        
        # Calculate time since capture started
        time_since_start = 0.0
        if self.start_time:
            time_since_start = (current_time - self.start_time).total_seconds()
        
        return {
            'capture_timestamp': current_time.isoformat(),
            'capture_time_formatted': current_time.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
            'time_since_start_seconds': round(time_since_start, 6),
            'packet_number': self.packet_count
        }
    
    def extract_statistical_details(self, packet) -> Dict[str, Any]:
        """Extract statistical information about the packet"""
        total_size = len(packet)
        
        # Layer sizes - handle potential None values
        eth_size = 14 if packet.haslayer(Ether) else 0
        
        try:
            ip_size = (packet[IP].ihl * 4) if packet.haslayer(IP) and packet[IP].ihl else 20
        except:
            ip_size = 20 if packet.haslayer(IP) else 0
            
        try:
            tcp_size = (packet[TCP].dataofs * 4) if packet.haslayer(TCP) and packet[TCP].dataofs else 20
        except:
            tcp_size = 20 if packet.haslayer(TCP) else 0
            
        payload_size = len(packet[Raw].load) if packet.haslayer(Raw) else 0
        
        return {
            'total_packet_size': total_size,
            'ethernet_header_size': eth_size,
            'ip_header_size': ip_size,
            'tcp_header_size': tcp_size,
            'payload_size': payload_size,
            'overhead_percentage': round(((total_size - payload_size) / total_size * 100), 2) if total_size > 0 else 0,
            'efficiency_percentage': round((payload_size / total_size * 100), 2) if total_size > 0 else 0
        }
    
    def packet_handler(self, packet):
        """Comprehensive packet processing"""
        if not packet.haslayer(TCP):  # Only capture TCP packets as requested
            return
        
        self.packet_count += 1
        
        try:
            packet_details = {
                'packet_id': self.packet_count,
                'ethernet_details': self.extract_ethernet_details(packet),
                'ip_details': self.extract_ip_details(packet),
                'tcp_details': self.extract_tcp_details(packet),
                'payload_details': self.extract_payload_details(packet),
                'timing_details': self.extract_timing_details(packet),
                'statistical_details': self.extract_statistical_details(packet),
                'raw_packet_hex': packet.original.hex() if hasattr(packet, 'original') else bytes(packet).hex(),
                'scapy_summary': packet.summary(),
                'layer_count': len(packet.layers()),
                'all_layers': [layer.name for layer in packet.layers()]
            }
            
            self.captured_packets.append(packet_details)
            
            # Print progress
            if self.packet_count % 10 == 0:
                elapsed = (datetime.now() - self.start_time).total_seconds()
                remaining = max(0, self.capture_duration - elapsed)
                print(f"📦 Captured {self.packet_count} TCP packets | ⏱️  {remaining:.1f}s remaining")
        
        except Exception as e:
            print(f"❌ Error processing packet {self.packet_count}: {e}")
    
    def save_to_json(self, filename: str = "normal.json"):
        """Save captured data to JSON file"""
        capture_summary = {
            'capture_metadata': {
                'interface': self.interface,
                'capture_duration_seconds': self.capture_duration,
                'actual_capture_time': (datetime.now() - self.start_time).total_seconds() if self.start_time else 0,
                'start_time': self.start_time.isoformat() if self.start_time else None,
                'end_time': datetime.now().isoformat(),
                'total_packets_captured': len(self.captured_packets),
                'tcp_packets_only': True
            },
            'packets': self.captured_packets
        }
        
        def json_serializer(obj):
            """Custom JSON serializer to handle Scapy objects"""
            # Handle FlagValue objects
            if hasattr(obj, '__class__') and 'FlagValue' in str(type(obj)):
                return int(obj)
            # Handle other Scapy objects
            if hasattr(obj, '__class__') and hasattr(obj, '__dict__'):
                return str(obj)
            # Handle bytes
            if isinstance(obj, bytes):
                return obj.decode('utf-8', errors='replace')
            # Handle sets
            if isinstance(obj, set):
                return list(obj)
            # Default fallback
            return str(obj)
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(capture_summary, f, indent=2, ensure_ascii=False, default=json_serializer)
        
        print(f"💾 Saved {len(self.captured_packets)} TCP packets to {filename}")
        
        # Print summary statistics
        if self.captured_packets:
            total_bytes = sum(p['statistical_details']['total_packet_size'] for p in self.captured_packets)
            avg_size = total_bytes / len(self.captured_packets)
            
            print(f"\n📊 CAPTURE SUMMARY:")
            print(f"   Total TCP packets: {len(self.captured_packets)}")
            print(f"   Total bytes captured: {total_bytes:,}")
            print(f"   Average packet size: {avg_size:.1f} bytes")
            print(f"   Capture rate: {len(self.captured_packets) / self.capture_duration:.1f} packets/sec")
    
    def start_capture(self):
        """Start the detailed packet capture"""
        # Verify interface exists
        interfaces = get_if_list()
        if self.interface not in interfaces:
            print(f"❌ Interface '{self.interface}' not found!")
            print(f"🔍 Available interfaces: {', '.join(interfaces)}")
            return
        
        print(f"🚀 Starting detailed TCP packet capture...")
        print(f"🔌 Interface: {self.interface}")
        print(f"⏱️  Duration: {self.capture_duration} seconds")
        print(f"🎯 Target: TCP packets only")
        print(f"💾 Output: normal.json")
        print(f"🛑 Starting capture in 3 seconds...\n")
        
        time.sleep(3)
        
        self.running = True
        self.start_time = datetime.now()
        
        try:
            # Start packet capture with timeout
            sniff(
                iface=self.interface,
                prn=self.packet_handler,
                store=0,  # Don't store packets in memory
                timeout=self.capture_duration,
                filter="tcp"  # Only capture TCP packets
            )
        except KeyboardInterrupt:
            print("\n🛑 Capture interrupted by user")
        except Exception as e:
            print(f"❌ Error during capture: {e}")
        finally:
            self.running = False
            print(f"\n✅ Capture completed!")
            self.save_to_json(r"E:\Coding\traffic_cap\normal.json")

def main():
    """Main function for detailed packet capture"""
    print("🔍 Detailed TCP Packet Capturer")
    print("="*50)
    
    # Auto-select the best interface
    interfaces = get_if_list()
    interface = r"\Device\NPF_{4ABD4330-8D6B-47F1-BC66-B848DE1EB391}"
    
    # Last resort: use first interface
    if not interface and interfaces:
        interface = r"\Device\NPF_{4ABD4330-8D6B-47F1-BC66-B848DE1EB391}"

    
    duration = 300
    
    # Allow command line overrides
    if len(sys.argv) > 1:
        interface = sys.argv[1]
    if len(sys.argv) > 2:
        try:
            duration = int(sys.argv[2])
        except ValueError:
            print("⚠️  Invalid duration, using default (30 seconds)")
    
    if not interface:
        print("❌ No network interfaces available!")
        return
    
    print(f"🔌 Auto-selected interface: {interface}")
    
    capturer = DetailedTrafficCapturer(interface=interface, capture_duration=duration)
    capturer.start_capture()

if __name__ == "__main__":
    main()
