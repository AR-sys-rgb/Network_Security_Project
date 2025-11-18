import re
import os
from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP,TCP
from scapy.packet import Raw
import SinglePacketsRemove as Sp
from collections import defaultdict

from itertools import combinations
from pathlib import Path

class Tcp80filtering:
    def __init__(self, input_pcap, captured_pcap,output_pcap, app_name, url, max_flows = 3):
        self.input_pcap = input_pcap
        self.captured_file_path = captured_pcap
        self.captured_pcap1 = captured_pcap
        self.output_pcap = output_pcap
        self.flow_pairs = defaultdict(list)
        self.flow_pairs1 = defaultdict(list)
        self.max_flows = max_flows
        self.total_file_size = 0
        self.capture_packets = []
        self.filtering_complete = False
        self.appName = app_name.lower()
        self.url = url.lower()
        self.tcp_80_appData_flows = []
        self.tcp_80_appData_flow_keys = set()
        self.domain_pattern = re.compile(re.escape(self.url),re.IGNORECASE)
        # Extract the main keyword from the entered URL
        core_keyword = re.split(r"[./]", self.url)[-2]  # e.g. 'wikidot' from 'www.wikidot.com'
        self.domain_keyword = core_keyword.lower()

    def process_packets_to_flows(self):
        packets = rdpcap(self.input_pcap)
        TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
        TCP_non_single_packets = Sp.SinglePacketsRemoval(TCP_packets).removeSinglePackets()

        for packet in TCP_non_single_packets:
            src,dst = packet[IP].src, packet[IP].dst
            sport,dport = packet[TCP].sport, packet[TCP].dport
            ip_port_pairs = tuple(sorted([(src, sport), (dst, dport)]))
            self.flow_pairs[ip_port_pairs].append(packet)

    def match_http_url(self, pkt):
        if not pkt.haslayer(TCP):
            return False
        if pkt[TCP].dport != 80 and pkt[TCP].sport != 80:
            return False
        if not pkt.haslayer(Raw):
            return False

        try:
            payload = pkt[Raw].load.decode(errors="ignore").lower()

            # Extract Host and Referer
            host_match = re.search(r"host:\s*([^\r\n]+)", payload)
            referer_match = re.search(r"referer:\s*([^\r\n]+)", payload)
            host_val = host_match.group(1).strip().lower() if host_match else ""
            referer_val = referer_match.group(1).strip().lower() if referer_match else ""

            # Match based on core keyword (e.g., 'wikidot')
            if self.domain_keyword in host_val or self.domain_keyword in referer_val:
                return True

            # Fallback: search in request payload
            if self.domain_keyword in payload:
                return True

        except Exception as e:
            print(f"[WARN] HTTP URL match failed: {e}")

        return False

    def capture_flows(self):
        min_flow_size = 1_000_000
        max_flow_size = 2_000_000
        tcp_80_notAppData_flows = []
        tcp_443_flows = []
        tcp_other_flows = []

        for ip_port, pkt_list in self.flow_pairs.items():
            ports = [ip_port[0][1], ip_port[1][1]]

            # Only check first 5 packets of the flow for app identification
            if any(self.match_http_url(pkt) for pkt in pkt_list):

                self.tcp_80_appData_flows.append(pkt_list)
                self.tcp_80_appData_flow_keys.add(ip_port)
            elif 80 in ports:
                tcp_80_notAppData_flows.append(pkt_list)
            elif 443 in ports:
                tcp_443_flows.append(pkt_list)
            else:
                tcp_other_flows.append(pkt_list)
        for flow_list in [self.tcp_80_appData_flows, tcp_80_notAppData_flows, tcp_443_flows, tcp_other_flows]:
            if self.capture_file_size(flow_list, min_flow_size, max_flow_size):
                break

    def capture_file_size(self, list_of_flows, min_size, max_size):
        max_single_flow_size = 1_000_000
        if self.filtering_complete:
            return True
        for flow in list_of_flows:
            flow_size = sum(len(pkt) for pkt in flow)
            if flow_size > max_single_flow_size:
                continue
            if self.total_file_size + flow_size > max_size:
                continue
            self.capture_packets.extend(flow)
            self.total_file_size += flow_size
            if (self.total_file_size >= min_size):
                self.write_captured_file()
                return True
        if (self.total_file_size >= min_size):
            self.write_captured_file()
            return True
        return False
    def write_captured_file(self):
        try:
            wrpcap(str(self.captured_file_path), self.capture_packets)
            final_size = os.path.getsize(str(self.captured_file_path)) / 1_000_000
            print(f"Stage 1 captured PCap: {self.captured_file_path}{final_size:.2f} MB")
            self.filtering_complete = True
        except Exception as e:
            print(f"Failed to write PCAP: {e}")

    def convert_packets_to_flows(self):
        packets = rdpcap(str(self.captured_file_path))
        tcp_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
        for pkt in tcp_packets:
            src, dst = pkt[IP].src, pkt[IP].dst
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            flow_key = tuple(sorted([(src, sport), (dst, dport)]))
            self.flow_pairs1[flow_key].append(pkt)
        print(f" Total TCP flows detected: {len(self.flow_pairs1)}")

    def extract_flows(self):
        min_total = 100_000
        max_total = 1000_000
        candidate = []
        # Step 1: Find flows that match the app SNI
        for key, flow in self.flow_pairs1.items():
            if any(self.match_http_url(pkt) for pkt in flow):
                size = sum(len(pkt) for pkt in flow)
                candidate.append((key, size, flow))
        if not candidate:
            print("No flows matched the sni")
            return
        sizes = [sz for _, sz, _ in candidate]
        print(
            f"Found {len(candidate)} candidate flows. Sizes (KB): min = {min(sizes) / 1000:.1f}, max = {max(sizes) / 1000:.1f}, avg = {sum(sizes) / len(sizes) / 1000:.1f}")
        single_in_range = [(k, s, f) for (k, s, f) in candidate if min_total <= s <= max_total]
        if single_in_range:
            # pick the largest single flow (most useful)
            best_single = max(single_in_range, key=lambda x: x[1])
            key, size, flow = best_single
            wrpcap(str(self.output_pcap), flow)
            print(f"✅ Final filtered PCAP: {self.output_pcap} ({size / 1_000_000:.3f} MB, 1 flow)")
            return

        # Filter out flows that are individually oversized (> MAX_TOTAL); they are strictly rejected
        viable = [(k, s, f) for (k, s, f) in candidate if s <= max_total]
        if not viable:
            print(
                f"⚠️ All candidate flows are > {max_total / 1000:.0f} KB. No suitable flows under {max_total / 1000:.0f} KB.")
            return

        best_combo = None
        for r in range(2, min(self.max_flows, len(viable)) + 1):
            best_for_r = None  # (total_size, items)
            for combo in combinations(viable, r):
                total = sum(item[1] for item in combo)
                if min_total <= total <= max_total:
                    if (best_for_r is None) or (total > best_for_r[0]):
                        best_for_r = (total, combo)
            if best_for_r:
                # prefer the first r that yields a valid combination (fewer flows) with max total
                best_combo = best_for_r
                break

        # 3) If no combo found with exact combination lengths up to max_flows,
        # attempt greedy fallback: start from largest flows and add until <= MAX_TOTAL and >= MIN_TOTAL
        if not best_combo:
            # sort viable descending by size to try to reach MIN_TOTAL with fewer flows
            viable_sorted = sorted(viable, key=lambda x: x[1], reverse=True)
            for start_idx in range(len(viable_sorted)):
                total = 0
                chosen = []
                for item in viable_sorted[start_idx:]:
                    if total + item[1] <= max_total:
                        chosen.append(item)
                        total += item[1]
                    if total >= min_total:
                        break
                if min_total <= total <= max_total and 1 < len(chosen) <= self.max_flows:
                    best_combo = (total, tuple(chosen))
                    break
        if best_combo:
            total_size, items = best_combo
            # flatten flows' packets into one list
            out_pkts = []
            for (k, s, flow) in items:
                print(f"✅ Selected flow {k} ({s / 1000:.1f} KB)")
                out_pkts.extend(flow)
            wrpcap(str(self.output_pcap), out_pkts)
            print(f"✅ Final filtered PCAP: {self.output_pcap} ({total_size / 1_000_000:.3f} MB, {len(items)} flows)")
            return

        # If we reached here: no single flow in range and no combination found
        print("⚠️ No suitable combination of flows found that yields total between 100 KB and 900 KB.")
        return

input_pcap = "C:/Users/Gowthami/Desktop/Archana_November/iOS/firefox3/iphone 16e.pcap"
captured_pcap = "C:/Users/Gowthami/Desktop/Archana_November/iOS/firefox3/iphone 16e C.pcap"
filtered_pcap = "C:/Users/Gowthami/Desktop/Archana_November/iOS/firefox3/iphone 16e F.pcap"

app_name = input("Enter the app name: ").strip()
if not app_name:
    raise ValueError("App name cannot be empty.")

url = input("Enter the URL related to the app: ").strip()
if not url:
    raise ValueError("URL cannot be empty.")

print(f"App Name: {app_name}")
print(f"URL: {url}")

tcpfiltering = Tcp80filtering(input_pcap, captured_pcap, filtered_pcap, app_name,url)
tcpfiltering.process_packets_to_flows()
tcpfiltering.capture_flows()
tcpfiltering.convert_packets_to_flows()
tcpfiltering.extract_flows()
