#!/usr/bin/env python3
"""
Packet Details Formatter
Reads normal.json and displays packet details in formatted tables
"""

import json
import sys
from datetime import datetime
from typing import Dict, List, Any

class PacketFormatter:
    def __init__(self, json_file: str = "normal.json"):
        self.json_file = json_file
        self.data = None
        
    def load_data(self):
        """Load packet data from JSON file"""
        try:
            with open(self.json_file, 'r', encoding='utf-8') as f:
                self.data = json.load(f)
            print(f"✅ Loaded data from {self.json_file}")
            return True
        except FileNotFoundError:
            print(f"❌ File {self.json_file} not found!")
            return False
        except json.JSONDecodeError as e:
            print(f"❌ Invalid JSON format: {e}")
            return False
        except Exception as e:
            print(f"❌ Error loading file: {e}")
            return False
    
    def print_capture_summary(self):
        """Print capture metadata summary"""
        if not self.data or 'capture_metadata' not in self.data:
            return
            
        meta = self.data['capture_metadata']
        
        print("\n" + "="*80)
        print("📊 CAPTURE SUMMARY")
        print("="*80)
        
        print(f"🔌 Interface: {meta.get('interface', 'Unknown')}")
        print(f"⏱️  Duration: {meta.get('capture_duration_seconds', 0)} seconds")
        print(f"🎯 Filter: TCP packets only")
        print(f"📦 Total Packets: {meta.get('total_packets_captured', 0)}")
        print(f"⏰ Start Time: {meta.get('start_time', 'Unknown')}")
        print(f"🏁 End Time: {meta.get('end_time', 'Unknown')}")
        
        if meta.get('actual_capture_time'):
            print(f"📈 Actual Duration: {meta['actual_capture_time']:.2f} seconds")
    
    def print_packet_overview_table(self):
        """Print overview table of all packets"""
        if not self.data or 'packets' not in self.data:
            print("❌ No packet data found")
            return
            
        packets = self.data['packets']
        
        if not packets:
            print("❌ No packets captured")
            return
        
        print("\n" + "="*120)
        print("📋 PACKET OVERVIEW TABLE")
        print("="*120)
        
        # Header
        header = f"{'ID':<4} {'Time':<12} {'Source':<18} {'Destination':<18} {'Size':<6} {'Flags':<8} {'Seq':<10} {'Ack':<10} {'Window':<8}"
        print(header)
        print("-" * len(header))
        
        # Packet rows
        for packet in packets:
            packet_id = packet.get('packet_id', 0)
            
            # Timing
            timing = packet.get('timing_details', {})
            time_since_start = timing.get('time_since_start_seconds', 0)
            time_str = f"{time_since_start:.3f}s"
            
            # IP details
            ip_details = packet.get('ip_details', {})
            src_ip = ip_details.get('src_ip', 'Unknown')
            dst_ip = ip_details.get('dst_ip', 'Unknown')
            
            # TCP details
            tcp_details = packet.get('tcp_details', {})
            src_port = tcp_details.get('src_port', 0)
            dst_port = tcp_details.get('dst_port', 0)
            seq_num = tcp_details.get('sequence_number', 0)
            ack_num = tcp_details.get('acknowledgment_number', 0)
            window = tcp_details.get('window_size', 0)
            
            # Format source and destination
            source = f"{src_ip}:{src_port}"
            destination = f"{dst_ip}:{dst_port}"
            
            # Flags
            active_flags = tcp_details.get('active_flags', [])
            flags_str = ''.join([flag[0] for flag in active_flags])  # First letter of each flag
            
            # Size
            stats = packet.get('statistical_details', {})
            size = stats.get('total_packet_size', 0)
            
            # Print row
            row = f"{packet_id:<4} {time_str:<12} {source:<18} {destination:<18} {size:<6} {flags_str:<8} {seq_num:<10} {ack_num:<10} {window:<8}"
            print(row)
    
    def print_detailed_packet_info(self, packet_id: int = None):
        """Print detailed information for specific packet(s)"""
        if not self.data or 'packets' not in self.data:
            print("❌ No packet data found")
            return
            
        packets = self.data['packets']
        
        if packet_id is not None:
            # Show specific packet
            target_packet = None
            for packet in packets:
                if packet.get('packet_id') == packet_id:
                    target_packet = packet
                    break
            
            if not target_packet:
                print(f"❌ Packet {packet_id} not found")
                return
                
            packets_to_show = [target_packet]
        else:
            # Show all packets
            packets_to_show = packets
        
        # Print each packet with enhanced separation
        total_packets = len(packets_to_show)
        for i, packet in enumerate(packets_to_show):
            # Clear page separator for each packet
            print(f"\n\n{'█'*120}")
            print(f"{'█'*50} PACKET ANALYSIS PAGE {i+1}/{total_packets} {'█'*50}")
            print(f"{'█'*120}")
            
            self._print_single_packet_details(packet)
            
            # Page break between packets (except for the last one)
            if i < len(packets_to_show) - 1:
                print(f"\n{'▼'*120}")
                print(f"{'PRESS ENTER TO CONTINUE TO NEXT PACKET...'.center(120)}")
                print(f"{'▼'*120}")
                # Uncomment the next line if you want to pause between packets
                # input()
    
    def print_packets_individually(self):
        """Print each packet on a separate 'page' with clear separation"""
        if not self.data or 'packets' not in self.data:
            print("❌ No packet data found")
            return
            
        packets = self.data['packets']
        
        if not packets:
            print("❌ No packets to display")
            return
        
        print(f"\n{'🌟'*60}")
        print(f"{'INDIVIDUAL PACKET ANALYSIS'.center(120)}")
        print(f"{'Total Packets: ' + str(len(packets))}'.center(120)")
        print(f"{'🌟'*60}")
        
        for i, packet in enumerate(packets):
            # Clear screen effect with multiple newlines and decorative border
            print(f"\n\n{'='*120}")
            print(f"{'='*120}")
            print(f"{'='*40} PACKET {i+1} OF {len(packets)} {'='*40}")
            print(f"{'='*120}")
            print(f"{'='*120}")
            
            # Display the packet details
            self._print_single_packet_details(packet)
            
            # Footer for each packet
            print(f"\n{'─'*120}")
            print(f"{'PACKET ANALYSIS COMPLETE'.center(120)}")
            if i < len(packets) - 1:
                print(f"{'NEXT: PACKET ' + str(i+2)}'.center(120)")
            else:
                print(f"{'THIS WAS THE LAST PACKET'.center(120)}")
            print(f"{'─'*120}")
            
            # Optional pause between packets
            if i < len(packets) - 1:
                print(f"\n{'▶'*120}")
                print(f"{'Press Enter to view next packet, or Ctrl+C to exit...'.center(120)}")
                print(f"{'▶'*120}")
                try:
                    input()
                except KeyboardInterrupt:
                    print(f"\n\n{'⛔'*120}")
                    print(f"{'ANALYSIS INTERRUPTED BY USER'.center(120)}")
                    print(f"{'⛔'*120}")
                    break
    
    def _print_single_packet_details(self, packet: Dict):
        """Print detailed information for a single packet"""
        packet_id = packet.get('packet_id', 0)
        
        # Enhanced visual separation with double borders
        print(f"\n{'#'*100}")
        print(f"{'#'*40} 📦 PACKET #{packet_id} ANALYSIS {'#'*40}")
        print(f"{'#'*100}")
        
        # Timing Information Section
        timing = packet.get('timing_details', {})
        print(f"\n┌{'─'*78}┐")
        print(f"│ ⏰ TIMING INFORMATION{' '*54}│")
        print(f"├{'─'*78}┤")
        print(f"│ 🕐 Capture Time      : {timing.get('capture_time_formatted', 'Unknown'):<50}│")
        print(f"│ ⏱️  Time Since Start : {timing.get('time_since_start_seconds', 0):.6f} seconds{' '*(50-len(f'{timing.get('time_since_start_seconds', 0):.6f} seconds'))}│")
        print(f"│ 🔢 Packet Number    : {timing.get('packet_number', 0):<50}│")
        print(f"└{'─'*78}┘")
        
        # Statistical Information Section
        stats = packet.get('statistical_details', {})
        print(f"\n┌{'─'*78}┐")
        print(f"│ 📊 SIZE BREAKDOWN{' '*61}│")
        print(f"├{'─'*78}┤")
        print(f"│ 📦 Total Packet Size : {stats.get('total_packet_size', 0)} bytes{' '*(50-len(f'{stats.get('total_packet_size', 0)} bytes'))}│")
        print(f"│ 🔌 Ethernet Header  : {stats.get('ethernet_header_size', 0)} bytes{' '*(50-len(f'{stats.get('ethernet_header_size', 0)} bytes'))}│")
        print(f"│ 🌐 IP Header        : {stats.get('ip_header_size', 0)} bytes{' '*(50-len(f'{stats.get('ip_header_size', 0)} bytes'))}│")
        print(f"│ 🚀 TCP Header       : {stats.get('tcp_header_size', 0)} bytes{' '*(50-len(f'{stats.get('tcp_header_size', 0)} bytes'))}│")
        print(f"│ 📄 Payload Size     : {stats.get('payload_size', 0)} bytes{' '*(50-len(f'{stats.get('payload_size', 0)} bytes'))}│")
        print(f"│ 📈 Overhead         : {stats.get('overhead_percentage', 0):.1f}%{' '*(50-len(f'{stats.get('overhead_percentage', 0):.1f}%'))}│")
        print(f"│ ⚡ Efficiency       : {stats.get('efficiency_percentage', 0):.1f}%{' '*(50-len(f'{stats.get('efficiency_percentage', 0):.1f}%'))}│")
        print(f"└{'─'*78}┘")
        
        # Ethernet Details Section
        eth = packet.get('ethernet_details', {})
        if eth:
            print(f"\n┌{'─'*78}┐")
            print(f"│ 🔌 ETHERNET LAYER{' '*59}│")
            print(f"├{'─'*78}┤")
            src_mac = eth.get('src_mac', 'Unknown')
            dst_mac = eth.get('dst_mac', 'Unknown')
            ethertype = f"{eth.get('ethertype', 'Unknown')} ({eth.get('ethertype_name', 'Unknown')})"
            print(f"│ 📤 Source MAC       : {src_mac:<50}│")
            print(f"│ 📥 Destination MAC  : {dst_mac:<50}│")
            print(f"│ 🏷️  EtherType        : {ethertype:<50}│")
            print(f"└{'─'*78}┘")
        
        # IP Details Section
        ip_details = packet.get('ip_details', {})
        if ip_details:
            print(f"\n┌{'─'*78}┐")
            print(f"│ 🌐 IP LAYER{' '*65}│")
            print(f"├{'─'*78}┤")
            print(f"│ 📌 Version          : {ip_details.get('version', 0):<50}│")
            print(f"│ 📏 Header Length    : {ip_details.get('header_length_bytes', 0)} bytes{' '*(50-len(f'{ip_details.get('header_length_bytes', 0)} bytes'))}│")
            print(f"│ 🎯 Type of Service  : {ip_details.get('type_of_service', 0):<50}│")
            print(f"│ 📐 Total Length     : {ip_details.get('total_length', 0)} bytes{' '*(50-len(f'{ip_details.get('total_length', 0)} bytes'))}│")
            print(f"│ 🆔 Identification   : {ip_details.get('identification', 0):<50}│")
            flags_str = f"{ip_details.get('flags', 0)} {ip_details.get('flags_detail', {})}"
            print(f"│ 🏁 Flags            : {flags_str:<50}│")
            print(f"│ 🧩 Fragment Offset  : {ip_details.get('fragment_offset', 0):<50}│")
            print(f"│ ⏳ TTL              : {ip_details.get('time_to_live', 0):<50}│")
            protocol_str = f"{ip_details.get('protocol', 0)} ({ip_details.get('protocol_name', 'Unknown')})"
            print(f"│ 🔧 Protocol         : {protocol_str:<50}│")
            print(f"│ ✅ Checksum         : {ip_details.get('header_checksum', 0):<50}│")
            print(f"│ 📤 Source IP        : {ip_details.get('src_ip', 'Unknown'):<50}│")
            print(f"│ 📥 Destination IP   : {ip_details.get('dst_ip', 'Unknown'):<50}│")
            print(f"└{'─'*78}┘")
        
        # TCP Details Section
        tcp_details = packet.get('tcp_details', {})
        if tcp_details:
            print(f"\n┌{'─'*78}┐")
            print(f"│ 🚀 TCP LAYER{' '*64}│")
            print(f"├{'─'*78}┤")
            print(f"│ 📤 Source Port      : {tcp_details.get('src_port', 0):<50}│")
            print(f"│ 📥 Destination Port : {tcp_details.get('dst_port', 0):<50}│")
            print(f"│ 🔢 Sequence Number  : {tcp_details.get('sequence_number', 0):<50}│")
            print(f"│ 🎯 Acknowledgment   : {tcp_details.get('acknowledgment_number', 0):<50}│")
            print(f"│ 📏 Data Offset      : {tcp_details.get('data_offset_bytes', 0)} bytes{' '*(50-len(f'{tcp_details.get('data_offset_bytes', 0)} bytes'))}│")
            flags_str = f"{tcp_details.get('flags', 0)} ({tcp_details.get('flags_hex', '0x0')})"
            print(f"│ 🏁 Flags            : {flags_str:<50}│")
            active_flags = ', '.join(tcp_details.get('active_flags', []))
            print(f"│ ⚡ Active Flags     : {active_flags:<50}│")
            print(f"│ 🪟 Window Size      : {tcp_details.get('window_size', 0):<50}│")
            print(f"│ ✅ Checksum         : {tcp_details.get('checksum', 0):<50}│")
            print(f"│ 🚨 Urgent Pointer   : {tcp_details.get('urgent_pointer', 0):<50}│")
            print(f"│ 🔗 Connection State : {tcp_details.get('connection_state', 'Unknown'):<50}│")
            
            # TCP Options
            options = tcp_details.get('options', [])
            if options:
                print(f"├{'─'*78}┤")
                print(f"│ ⚙️  TCP Options ({len(options)}){' '*(60-len(f'TCP Options ({len(options)})'))}│")
                for i, opt in enumerate(options):
                    opt_str = f"{opt.get('name', 'Unknown')}: {opt.get('value', 'N/A')}"
                    print(f"│   {i+1}. {opt_str:<70}│")
            print(f"└{'─'*78}┘")
        
        # Payload Details Section
        payload = packet.get('payload_details', {})
        print(f"\n┌{'─'*78}┐")
        print(f"│ 📄 PAYLOAD INFORMATION{' '*54}│")
        print(f"├{'─'*78}┤")
        
        if payload.get('has_payload'):
            print(f"│ ✅ Has Payload       : Yes{' '*47}│")
            print(f"│ 📏 Size             : {payload.get('payload_size', 0)} bytes{' '*(50-len(f'{payload.get('payload_size', 0)} bytes'))}│")
            print(f"│ 🎲 Entropy          : {payload.get('payload_entropy', 0):.4f}{' '*(50-len(f'{payload.get('payload_entropy', 0):.4f}'))}│")
            hash_md5 = payload.get('payload_hash_md5', 'Unknown')
            if len(hash_md5) > 45:
                hash_md5 = hash_md5[:45] + "..."
            print(f"│ 🔐 MD5 Hash         : {hash_md5:<50}│")
            print(f"│ 📝 Printable Chars  : {payload.get('printable_chars', 0):<50}│")
            print(f"│ 🔢 Binary Chars     : {payload.get('binary_chars', 0):<50}│")
            
            # Show payload preview
            preview = payload.get('payload_preview', '')
            ascii_repr = payload.get('payload_ascii', '')
            if preview:
                if len(preview) > 45:
                    preview = preview[:45] + "..."
                print(f"├{'─'*78}┤")
                print(f"│ 👀 Payload Preview  : {preview:<50}│")
            if ascii_repr and ascii_repr != '[Binary data]':
                ascii_short = ascii_repr[:45] + "..." if len(ascii_repr) > 45 else ascii_repr
                print(f"│ 📖 ASCII Repr       : {ascii_short:<50}│")
        else:
            print(f"│ ❌ Has Payload       : No{' '*48}│")
        
        print(f"└{'─'*78}┘")
        
        # Add separator between packets
        print(f"\n{'='*100}")
        print(f"{'END OF PACKET #{packet_id}'.center(100)}")
        print(f"{'='*100}\n")

    def print_summary_statistics(self):
        """Print summary statistics of all packets"""
        if not self.data or 'packets' not in self.data:
            print("❌ No packet data found")
            return
            
        packets = self.data['packets']
        
        if not packets:
            print("❌ No packets to analyze")
            return
        
        print(f"\n{'='*60}")
        print("📈 TRAFFIC ANALYSIS SUMMARY")
        print(f"{'='*60}")
        
        # Basic stats
        total_packets = len(packets)
        total_bytes = sum(p.get('statistical_details', {}).get('total_packet_size', 0) for p in packets)
        avg_size = total_bytes / total_packets if total_packets > 0 else 0
        
        print(f"📦 Total Packets: {total_packets}")
        print(f"📊 Total Bytes: {total_bytes:,} bytes ({total_bytes/1024:.2f} KB)")
        print(f"📏 Average Packet Size: {avg_size:.1f} bytes")
        
        # Protocol analysis
        ip_count = sum(1 for p in packets if p.get('ip_details', {}).get('src_ip'))
        tcp_count = sum(1 for p in packets if p.get('tcp_details', {}).get('src_port'))
        
        print(f"\n🔍 Protocol Breakdown:")
        print(f"   IP Packets: {ip_count}")
        print(f"   TCP Packets: {tcp_count}")
        
        # Flag analysis
        flag_counts = {}
        for packet in packets:
            flags = packet.get('tcp_details', {}).get('active_flags', [])
            for flag in flags:
                flag_counts[flag] = flag_counts.get(flag, 0) + 1
        
        if flag_counts:
            print(f"\n🏁 TCP Flag Usage:")
            for flag, count in sorted(flag_counts.items()):
                print(f"   {flag}: {count} packets")
        
        # Unique IPs
        src_ips = set()
        dst_ips = set()
        for packet in packets:
            ip_details = packet.get('ip_details', {})
            if ip_details.get('src_ip'):
                src_ips.add(ip_details['src_ip'])
            if ip_details.get('dst_ip'):
                dst_ips.add(ip_details['dst_ip'])
        
        print(f"\n🌐 IP Address Analysis:")
        print(f"   Unique Source IPs: {len(src_ips)}")
        print(f"   Unique Destination IPs: {len(dst_ips)}")
        
        if src_ips:
            print(f"   Source IPs: {', '.join(sorted(src_ips))}")
        if dst_ips:
            print(f"   Destination IPs: {', '.join(sorted(dst_ips))}")

def main():
    """Main function"""
    print("🔍 Packet Details Formatter")
    print("="*50)
    
    json_file = "normal.json"
    packet_id = None
    show_individually = False
    
    # Parse command line arguments
    for i, arg in enumerate(sys.argv[1:], 1):
        if arg.endswith('.json'):
            json_file = arg
        elif arg == '--individual' or arg == '-i':
            show_individually = True
        elif arg == '--help' or arg == '-h':
            print("\n💡 Usage Options:")
            print("  python format_packets.py                    - Show all packets with standard formatting")
            print("  python format_packets.py [packet_id]        - Show specific packet details")
            print("  python format_packets.py [filename.json]    - Use different JSON file")
            print("  python format_packets.py --individual       - Show each packet on separate 'pages'")
            print("  python format_packets.py -i                 - Same as --individual")
            print("  python format_packets.py --help             - Show this help")
            return
        else:
            try:
                packet_id = int(arg)
            except ValueError:
                print(f"⚠️  Invalid argument: {arg}")
                print("Use --help for usage options")
                return
    
    # Initialize formatter
    formatter = PacketFormatter(json_file)
    
    if not formatter.load_data():
        return
    
    # Display information based on options
    if show_individually:
        print(f"\n🎯 Individual Packet Analysis Mode")
        formatter.print_packets_individually()
    else:
        # Standard display
        formatter.print_capture_summary()
        formatter.print_summary_statistics()
        formatter.print_packet_overview_table()
        
        # Show detailed packet info
        if packet_id is not None:
            print(f"\n🔎 Showing detailed information for packet {packet_id}:")
            formatter.print_detailed_packet_info(packet_id)
        else:
            print(f"\n🔎 Showing detailed information for all packets:")
            formatter.print_detailed_packet_info()
    
    print(f"\n✅ Analysis complete!")
    print(f"\n💡 Usage Options:")
    print(f"   python format_packets.py [packet_id]        - Show specific packet")
    print(f"   python format_packets.py [filename.json]    - Use different file")
    print(f"   python format_packets.py --individual       - Show packets on separate pages")
    print(f"   python format_packets.py --help             - Show all options")

if __name__ == "__main__":
    main()
