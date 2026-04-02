import re
from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP,TCP
from scapy.packet import Raw
import SinglePacketsRemove as Sp
from collections import defaultdict
from itertools import combinations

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

    def packets_to_flows(self):
        """
        Process packets from PCAP file and group them into bidirectional TCP flows
        using Flow Key normalization/canonical representation/symmetry reduction
        This method reads packets from the input PCAP file using scapy.

        But if file is not found, handles FileNotFoundError is caught and RunTimeError
        is raised to stop execution.

        The packets are filtered to include only TCP packets using linear scan,and flows containing
        a single packet are removed.

        Bidirectional flow is created using source/destination IP addresses and port numbers
        so that traffic between 2 end points is treated as same flow(A->B,B->A)

        Each packet is grouped into self.flow_pairs a dictionary where flow_key is a list of packets
        Raises RunTimeError if input pcap is not found.
        """
        try:
            packets = rdpcap(self.input_pcap)
        except FileNotFoundError:
            raise RuntimeError("packets not found")
        #filters tcp packets
        TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]

        # calls method to remove single packets in tcp packets
        TCP_non_single_packets = Sp.SinglePacketsRemoval().removeSinglePackets(TCP_packets)

        for packet in TCP_non_single_packets:
            # extract packet's source and destination ip addresses
            src,dst = packet[IP].src, packet[IP].dst
            # extract packet's source and dest port numbers
            sport,dport = packet[TCP].sport, packet[TCP].dport
            # create ip port pairs where (A->B and B->A) maps to the same flow key
            ip_port_pairs = tuple(sorted([(src, sport), (dst, dport)]))
            # packet matching this flow key will be appended to the list
            self.flow_pairs[ip_port_pairs].append(packet)
    def match_http_url(self, pkt):
        """
        checks if the packet contains HTTP payload matching a target domain

        For packets on port 80, extract and decode payload while removing invalid data

        Search for 'host name' and 'referrer name' in payload using regex and extract  their values

        Return True if domain name is found in host value or referer value, else return false

        If payload is not found then no matching domain
        """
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

    def classify_flows(self):
        """
        Classify TCP flows into categories and select flows to get
        the target capture size.

        This method uses self.fow_pairs to group flows into 4
        categories based on port numbers and sni matching.

        1.tcp_80_appData_flows
        2.tcp_80_notAppData_flows
        3.tcp_443_flows
        4.tcp_other_flows

        Categorized flows are processed in priority using fallback strategy to
        build a captured pcap of size 1000kb-2000kb

        Using Greedy Algorithm:For each category flows are iteratively added until size condition is met.
        captured pcap is written to output file and iteration breaks
        """
        min_flow_size = 1_000_000
        max_flow_size = 2_000_000
        tcp_80_notAppData_flows = []
        tcp_443_flows = []
        tcp_other_flows = []

        # classify all flows into 4 seperate lists using port numbers as condition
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
        # use flows and fallback strategy to get capture pcap size greater than 1000KB
        for flow_list in [self.tcp_80_appData_flows, tcp_80_notAppData_flows, tcp_443_flows, tcp_other_flows]:
            #if captured file size method returns True break from the loop,False means iterate  to the next
            if self.capture_file_size(flow_list, min_flow_size, max_flow_size):
                break

    def capture_file_size(self, list_of_flows, min_size, max_size):
        """
        Accumulate flows until captured file size falls within target range
        and write the captured packets as final pcap.

        This method iterates through a list_of_flows selectively where each flow's size
        is calculated and added to captured packets list if size less than 1Mb and
        total file size range is less than 1Mb

        Flows are added incrementally until the total size reaches 1Mb or greater and
        captured pcap is written to captured file path and loop breaks

        Inputs:flow_list,min_flow_size,max_flow_size
        Return Bool
        """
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
        #if total file size is greater than 1000kb and less than 2000kb the return True to caller
        if (self.total_file_size >= min_size):
            self.write_captured_file()
            return True
        #if not return false to the caller
        return False
    def write_captured_file(self):
        """
        This method will write captured pcap to captured_file_path
        Will indicate filtering complete to true and return True to break the loop
        """
        #captured pcap is stored in file path
        wrpcap(str(self.captured_file_path), self.capture_packets)
        # filtering process is complete
        self.filtering_complete = True
    def convert_packets_to_flows(self):
        """
        Process packets from captured_packets PCAP file and group them into bidirectional TCP flows
        using Flow Key normalization/canonical representation/symmetry reduction
        This method reads packets from the captured PCAP file using scapy.

        But if file is not found, handles FileNotFoundError is caught and RunTimeError
        is raised to stop execution.

        The packets are filtered to include only TCP packets using linear scan

        Bidirectional flow is created using source/destination IP addresses and port numbers
        so that traffic between 2 end points is treated as same flow(A->B,B->A)

        Each packet is grouped into self.captured_flow_pairs a dictionary where flow_key is a list of packets
        Raises RunTimeError if captured_packets pcap is not found.
        """

        try:
            packets = rdpcap(str(self.captured_file_path))
        except FileNotFoundError:
            raise RuntimeError("captured packets not found")
        # from captured packets filter only tcp packets
        tcp_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]

        # loop through captured packets
        for pkt in tcp_packets:
            # extract source and destination ip addresses
            src, dst = pkt[IP].src, pkt[IP].dst
            # extract source and destination port numbers
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            # create a flow key using (ip,port)pairs
            # sorted ensures bidirectional traffic(A->B and B->A) maps to the same flow key
            flow_key = tuple(sorted([(src, sport), (dst, dport)]))
            # packet matching this flow key will be appended to the list
            self.flow_pairs1[flow_key].append(pkt)

    def extract_flows(self):
        """
        Extract and filter flows form captured PCAP file based on sni and size

        This method iterates through captured flows, selects those containing packets
        with matching sni

        Calculates the size of each matching flow and adds to candidate list

        Filters flows size that fall within 100Kb-1000Kb and add to single_in_range list.

        Largest flow is selected from filtered list

        Writes the selected flow to output PCAP file path

        If no flows match the sni or size criteria method will exit with no flows written

        """
        min_total = 100_000
        max_total = 1000_000
        candidate = []
        #Step 1: Find flows that match the app SNI
        for key, flow in self.flow_pairs1.items():
            # check any pkt matches sni
            if any(self.match_http_url(pkt) for pkt in flow):
                # if yes calculate the total size of each flow
                size = sum(len(pkt) for pkt in flow)
                # adds key,size,flow to candidate list
                candidate.append((key, size, flow))

        # if candidate is empty return to end of captured packets
        if not candidate:
            print("No flows matched the sni")
            return
        flow_sizes = []
        # sizes is a list comprehension that contains size of flows
        for key, size, flow in candidate:
            flow_sizes.append(size)
        # contains flows from candidate that meets SIZE requirement between 100kb to 1000kb
        single_in_range = [(key, size, flow) for (key, size, flow) in candidate if min_total <= size <= max_total]
        if single_in_range:
            # pick the largest single flow
            best_single = max(single_in_range, key=lambda x: x[1])
            key, size, flow = best_single
            # write that flow to output file path
            wrpcap(str(self.output_pcap), flow)
            print(f"✅ Final filtered PCAP: {self.output_pcap} ({int(size / 1_000)} MB, 1 flow)")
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
        #
        # # 3) If no combo found with exact combination lengths up to max_flows,
        # # attempt greedy fallback: start from largest flows and add until <= MAX_TOTAL and >= MIN_TOTAL
        # if not best_combo:
        #     # sort viable descending by size to try to reach MIN_TOTAL with fewer flows
        #     viable_sorted = sorted(viable, key=lambda x: x[1], reverse=True)
        #     for start_idx in range(len(viable_sorted)):
        #         total = 0
        #         chosen = []
        #         for item in viable_sorted[start_idx:]:
        #             if total + item[1] <= max_total:
        #                 chosen.append(item)
        #                 total += item[1]
        #             if total >= min_total:
        #                 break
        #         if min_total <= total <= max_total and 1 < len(chosen) <= self.max_flows:
        #             best_combo = (total, tuple(chosen))
        #             break
        # if best_combo:
        #     total_size, items = best_combo
        #     # flatten flows' packets into one list
        #     out_pkts = []
        #     for (k, s, flow) in items:
        #         print(f"✅ Selected flow {k} ({s / 1000:.1f} KB)")
        #         out_pkts.extend(flow)
        #     wrpcap(str(self.output_pcap), out_pkts)
        #     print(f"✅ Final filtered PCAP: {self.output_pcap} ({total_size / 1_000_000:.3f} MB, {len(items)} flows)")
        #     return
        #
        # # If we reached here: no single flow in range and no combination found
        print("⚠️ No suitable combination of flows found that yields total between 100 KB and 900 KB.")
        return

input_file = "D:/Archana/Archana_April_2026/Android/jiosaavn1/Moto_G64.pcap"
captured_file = "D:/Archana/Archana_April_2026/Android/jiosaavn1/Moto_G64_C.pcap"
output_filtered_file = "D:/Archana/Archana_April_2026/Android/jiosaavn1/Moto_G64_F.pcap"

#Enter the app name
app = input("Enter the app name: ").strip()
if not app:
    raise ValueError("App name cannot be empty.")

#enter the hostname
hostname_url = input("Enter the URL related to the app: ").strip()
if not hostname_url:
    raise ValueError("URL cannot be empty.")

print(f"App Name: {app}")
print(f"URL: {hostname_url}")

tcpfiltering = Tcp80filtering(input_pcap=input_file, captured_pcap=captured_file, output_pcap=output_filtered_file, app_name=app,url=hostname_url)

tcpfiltering.packets_to_flows()
tcpfiltering.classify_flows()
tcpfiltering.convert_packets_to_flows()
tcpfiltering.extract_flows()
