#!/usr/bin/env python3
"""
Network Packet Capture and Analysis Tool

This program captures and analyzes network packets to understand network protocols
and data flow. It demonstrates how packets are structured and provides insights
into network communication.

Requirements:
- scapy: pip install scapy
- Run with administrator/root privileges for packet capture
- Optional: colorama for colored output (pip install colorama)

Educational Purpose: Learn network protocols, packet structure, and data flow analysis
"""

from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether, ARP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.http import HTTPRequest, HTTPResponse
import argparse
import sys
import time
from collections import defaultdict, Counter
from datetime import datetime
import threading
import signal

try:
    from colorama import init, Fore, Back, Style

    init(autoreset=True)
    COLORS_AVAILABLE = True
except ImportError:
    COLORS_AVAILABLE = False


    class Fore:
        RED = GREEN = BLUE = YELLOW = MAGENTA = CYAN = WHITE = RESET = ""


    class Style:
        BRIGHT = DIM = RESET_ALL = ""


class PacketAnalyzer:
    def __init__(self, interface=None, filter_expr=None, count=0, output_file=None):
        self.interface = interface
        self.filter_expr = filter_expr
        self.count = count
        self.output_file = output_file
        self.packet_count = 0
        self.start_time = time.time()
        self.running = True

        # Statistics tracking
        self.protocol_stats = Counter()
        self.ip_stats = defaultdict(int)
        self.port_stats = defaultdict(int)
        self.packet_sizes = []
        self.captured_packets = []

    def print_banner(self):
        """Print program banner with information"""
        banner = f"""
{Fore.CYAN}{'=' * 70}
{Fore.YELLOW}    Network Packet Capture & Analysis Tool
{Fore.CYAN}{'=' * 70}
{Fore.GREEN}Interface: {self.interface or 'Auto-detect'}
{Fore.GREEN}Filter: {self.filter_expr or 'None (all packets)'}
{Fore.GREEN}Count: {self.count or 'Unlimited'}
{Fore.GREEN}Output: {self.output_file or 'Console only'}
{Fore.CYAN}{'=' * 70}{Style.RESET_ALL}
"""
        print(banner)

    def get_protocol_name(self, packet):
        """Extract protocol name from packet"""
        if packet.haslayer(TCP):
            return "TCP"
        elif packet.haslayer(UDP):
            return "UDP"
        elif packet.haslayer(ICMP):
            return "ICMP"
        elif packet.haslayer(ARP):
            return "ARP"
        elif packet.haslayer(IPv6):
            return "IPv6"
        elif packet.haslayer(DNS):
            return "DNS"
        else:
            return "OTHER"

    def analyze_packet_structure(self, packet):
        """Analyze and display packet layer structure"""
        layers = []
        layer = packet
        while layer:
            layers.append(layer.__class__.__name__)
            layer = layer.payload if hasattr(layer, 'payload') else None
        return " -> ".join(layers)

    def extract_payload_info(self, packet):
        """Extract and analyze payload information"""
        payload_info = {}

        # HTTP Analysis
        if packet.haslayer(HTTPRequest):
            http_req = packet[HTTPRequest]
            payload_info['HTTP_Method'] = http_req.Method.decode() if http_req.Method else 'Unknown'
            payload_info['HTTP_Host'] = http_req.Host.decode() if http_req.Host else 'Unknown'
            payload_info['HTTP_Path'] = http_req.Path.decode() if http_req.Path else 'Unknown'

        elif packet.haslayer(HTTPResponse):
            http_resp = packet[HTTPResponse]
            payload_info['HTTP_Status'] = http_resp.Status_Code.decode() if http_resp.Status_Code else 'Unknown'

        # DNS Analysis
        elif packet.haslayer(DNS):
            dns = packet[DNS]
            if dns.qr == 0:  # Query
                if dns.qd:
                    payload_info['DNS_Query'] = dns.qd.qname.decode() if dns.qd.qname else 'Unknown'
            else:  # Response
                if dns.an:
                    payload_info['DNS_Answer'] = str(dns.an.rdata) if hasattr(dns.an, 'rdata') else 'Unknown'

        # Raw payload size
        if Raw in packet:
            payload_info['Raw_Size'] = len(packet[Raw].load)
            # Show first 50 bytes of payload (printable chars only)
            raw_data = packet[Raw].load[:50]
            printable = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in raw_data)
            payload_info['Raw_Preview'] = printable

        return payload_info

    def format_packet_info(self, packet):
        """Format packet information for display"""
        info = {
            'timestamp': datetime.now().strftime("%H:%M:%S.%f")[:-3],
            'size': len(packet),
            'protocol': self.get_protocol_name(packet),
            'structure': self.analyze_packet_structure(packet),
            'src_ip': 'N/A',
            'dst_ip': 'N/A',
            'src_port': 'N/A',
            'dst_port': 'N/A',
            'flags': 'N/A',
            'payload': {}
        }

        # Extract IP information
        if packet.haslayer(IP):
            ip = packet[IP]
            info['src_ip'] = ip.src
            info['dst_ip'] = ip.dst
            info['ttl'] = ip.ttl
            info['ip_len'] = ip.len

        elif packet.haslayer(IPv6):
            ipv6 = packet[IPv6]
            info['src_ip'] = ipv6.src
            info['dst_ip'] = ipv6.dst
            info['protocol'] = 'IPv6'

        # Extract port information
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            info['src_port'] = tcp.sport
            info['dst_port'] = tcp.dport
            # TCP Flags
            flags = []
            if tcp.flags & 0x01: flags.append('FIN')
            if tcp.flags & 0x02: flags.append('SYN')
            if tcp.flags & 0x04: flags.append('RST')
            if tcp.flags & 0x08: flags.append('PSH')
            if tcp.flags & 0x10: flags.append('ACK')
            if tcp.flags & 0x20: flags.append('URG')
            info['flags'] = ','.join(flags) if flags else 'None'
            info['seq'] = tcp.seq
            info['ack'] = tcp.ack

        elif packet.haslayer(UDP):
            udp = packet[UDP]
            info['src_port'] = udp.sport
            info['dst_port'] = udp.dport
            info['udp_len'] = udp.len

        # Extract ARP information
        if packet.haslayer(ARP):
            arp = packet[ARP]
            info['src_ip'] = arp.psrc
            info['dst_ip'] = arp.pdst
            info['arp_op'] = arp.op
            info['src_mac'] = arp.hwsrc
            info['dst_mac'] = arp.hwdst

        # Extract payload information
        info['payload'] = self.extract_payload_info(packet)

        return info

    def display_packet(self, packet_info):
        """Display formatted packet information"""
        print(f"\n{Fore.YELLOW}{'=' * 80}")
        print(f"{Fore.CYAN}Packet #{self.packet_count} - {packet_info['timestamp']}")
        print(f"{Fore.YELLOW}{'=' * 80}")

        # Basic packet info
        print(f"{Fore.GREEN}Size: {packet_info['size']} bytes")
        print(f"{Fore.GREEN}Protocol: {packet_info['protocol']}")
        print(f"{Fore.GREEN}Layer Structure: {packet_info['structure']}")

        # Network layer info
        if packet_info['src_ip'] != 'N/A':
            print(f"{Fore.BLUE}Source IP: {packet_info['src_ip']}")
            print(f"{Fore.BLUE}Destination IP: {packet_info['dst_ip']}")

        if packet_info['src_port'] != 'N/A':
            print(f"{Fore.MAGENTA}Source Port: {packet_info['src_port']}")
            print(f"{Fore.MAGENTA}Destination Port: {packet_info['dst_port']}")

        # Protocol specific info
        if packet_info['protocol'] == 'TCP' and packet_info['flags'] != 'N/A':
            print(f"{Fore.RED}TCP Flags: {packet_info['flags']}")
            if 'seq' in packet_info:
                print(f"{Fore.RED}Sequence: {packet_info['seq']}")
            if 'ack' in packet_info:
                print(f"{Fore.RED}Acknowledgment: {packet_info['ack']}")

        # Payload information
        if packet_info['payload']:
            print(f"{Fore.WHITE}Payload Information:")
            for key, value in packet_info['payload'].items():
                print(f"  {key}: {value}")

    def packet_handler(self, packet):
        """Handle each captured packet"""
        if not self.running:
            return

        self.packet_count += 1
        packet_info = self.format_packet_info(packet)

        # Update statistics
        protocol = packet_info['protocol']
        self.protocol_stats[protocol] += 1
        self.packet_sizes.append(packet_info['size'])

        if packet_info['src_ip'] != 'N/A':
            self.ip_stats[packet_info['src_ip']] += 1
            self.ip_stats[packet_info['dst_ip']] += 1

        if packet_info['src_port'] != 'N/A':
            self.port_stats[packet_info['src_port']] += 1
            self.port_stats[packet_info['dst_port']] += 1

        # Store packet for analysis
        self.captured_packets.append({
            'packet': packet,
            'info': packet_info,
            'timestamp': time.time()
        })

        # Display packet
        self.display_packet(packet_info)

        # Write to file if specified
        if self.output_file:
            self.write_packet_to_file(packet_info)

        # Stop if count reached
        if self.count > 0 and self.packet_count >= self.count:
            self.running = False
            return False

    def write_packet_to_file(self, packet_info):
        """Write packet information to output file"""
        try:
            with open(self.output_file, 'a') as f:
                f.write(f"Packet #{self.packet_count} - {packet_info['timestamp']}\n")
                f.write(f"Protocol: {packet_info['protocol']}, Size: {packet_info['size']} bytes\n")
                f.write(f"Source: {packet_info['src_ip']}:{packet_info['src_port']}\n")
                f.write(f"Destination: {packet_info['dst_ip']}:{packet_info['dst_port']}\n")
                if packet_info['payload']:
                    f.write(f"Payload: {packet_info['payload']}\n")
                f.write("-" * 50 + "\n")
        except Exception as e:
            print(f"{Fore.RED}Error writing to file: {e}")

    def display_statistics(self):
        """Display capture statistics"""
        duration = time.time() - self.start_time

        print(f"\n{Fore.CYAN}{'=' * 60}")
        print(f"{Fore.YELLOW}    CAPTURE STATISTICS")
        print(f"{Fore.CYAN}{'=' * 60}")
        print(f"{Fore.GREEN}Total Packets Captured: {self.packet_count}")
        print(f"{Fore.GREEN}Capture Duration: {duration:.2f} seconds")
        print(f"{Fore.GREEN}Average Rate: {self.packet_count / duration:.2f} packets/sec")

        if self.packet_sizes:
            avg_size = sum(self.packet_sizes) / len(self.packet_sizes)
            print(f"{Fore.GREEN}Average Packet Size: {avg_size:.2f} bytes")
            print(f"{Fore.GREEN}Total Data Captured: {sum(self.packet_sizes)} bytes")

        # Protocol distribution
        print(f"\n{Fore.BLUE}Protocol Distribution:")
        for protocol, count in self.protocol_stats.most_common():
            percentage = (count / self.packet_count) * 100
            print(f"  {protocol}: {count} packets ({percentage:.1f}%)")

        # Top source IPs
        print(f"\n{Fore.MAGENTA}Top Source/Destination IPs:")
        for ip, count in list(self.ip_stats.most_common(5)):
            print(f"  {ip}: {count} packets")

        # Top ports
        print(f"\n{Fore.YELLOW}Top Ports:")
        for port, count in list(self.port_stats.most_common(5)):
            print(f"  Port {port}: {count} packets")

    def signal_handler(self, signum, frame):
        """Handle interrupt signals gracefully"""
        print(f"\n{Fore.RED}Capture interrupted by user...")
        self.running = False

    def start_capture(self):
        """Start packet capture"""
        signal.signal(signal.SIGINT, self.signal_handler)

        self.print_banner()
        print(f"{Fore.GREEN}Starting packet capture... Press Ctrl+C to stop\n")

        try:
            # Start packet capture
            sniff(
                iface=self.interface,
                filter=self.filter_expr,
                prn=self.packet_handler,
                count=self.count if self.count > 0 else 0,
                stop_filter=lambda x: not self.running
            )
        except PermissionError:
            print(f"{Fore.RED}Error: Permission denied. Please run with administrator/root privileges.")
            sys.exit(1)
        except Exception as e:
            print(f"{Fore.RED}Error during capture: {e}")
            sys.exit(1)
        finally:
            self.display_statistics()


def main():
    parser = argparse.ArgumentParser(
        description="Network Packet Capture and Analysis Tool",
        epilog="""
Examples:
  python packet_analyzer.py                          # Capture all packets
  python packet_analyzer.py -f "tcp port 80"        # Capture HTTP traffic
  python packet_analyzer.py -f "icmp" -c 10         # Capture 10 ICMP packets
  python packet_analyzer.py -i eth0 -f "udp"        # Capture UDP on eth0
  python packet_analyzer.py -f "dns" -o dns.txt     # Save DNS packets to file
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument('-i', '--interface',
                        help='Network interface to capture on (default: auto-detect)')
    parser.add_argument('-f', '--filter',
                        help='BPF filter expression (e.g., "tcp port 80", "icmp", "host 192.168.1.1")')
    parser.add_argument('-c', '--count', type=int, default=0,
                        help='Number of packets to capture (0 = unlimited)')
    parser.add_argument('-o', '--output',
                        help='Output file to save packet information')
    parser.add_argument('--list-interfaces', action='store_true',
                        help='List available network interfaces')

    args = parser.parse_args()

    # List interfaces if requested
    if args.list_interfaces:
        print("Available network interfaces:")
        for iface in get_if_list():
            print(f"  {iface}")
        sys.exit(0)

    # Create and start analyzer
    analyzer = PacketAnalyzer(
        interface=args.interface,
        filter_expr=args.filter,
        count=args.count,
        output_file=args.output
    )

    analyzer.start_capture()


if __name__ == "__main__":
    main()