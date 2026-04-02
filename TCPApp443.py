from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP,TCP
from scapy.layers.tls.handshake import TLSClientHello
import SinglePacketsRemove as Sp
from collections import defaultdict
from itertools import combinations

class Tcp443filtering:
        def __init__(self, input_pcap, captured_pcap,output_pcap, app_name, max_flows = 3):
                self.input_pcap = input_pcap
                self.captured_file_path = captured_pcap
                self.captured_pcap1 = captured_pcap
                self.output_pcap = output_pcap
                self.flow_pairs = defaultdict(list)
                self.captured_flow_pairs = defaultdict(list)
                self.max_flows = max_flows
                self.total_file_size = 0
                self.capture_packets = []
                self.filtering_complete = False
                self.appName = app_name.lower()
                self.tcp_443_appData_flows = []
                self.tcp_443_appData_flow_keys = set()

        #converts list of packets to list of flows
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
                        packets = rdpcap(str(self.input_pcap))
                except FileNotFoundError:
                        raise RuntimeError("no packets")
                #linear traversal to iterate and check for tcp packets only
                TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]

                #remove single packets
                TCP_non_single_packets = Sp.SinglePacketsRemoval().removeSinglePackets(packets=TCP_packets)

                for packet in TCP_non_single_packets:
                        #extract packet's source and destination ip addresses
                        src_ip,dst_ip = packet[IP].src, packet[IP].dst
                        #extract packet's source and dest port numbers
                        sport,dport = packet[TCP].sport, packet[TCP].dport
                        #Flow key Normalization:create a flow key where (A->B and B->A)packets maps to the same flow key
                        flow_key = tuple(([(src_ip, sport), (dst_ip, dport)]))
                        #packet matching this flow key will be appended to the list
                        self.flow_pairs[flow_key].append(packet)


        def sni_match(self, pkt):
                """
                Checks if packet has app data or not.

                1.Checks if the packet has client hello extensions
                2.Extension has server name and retreives server names
                3.Access the sni from server names which is first element
                4.Checks if sni is in bytes,decode to ignore invalid data, convert to lower case and strip spaces
                5.Finally check if app name in sni
                6.Return True to caller,indicating app data found

                7.check if packet has TCP and its payload
                8.Convert the payload to bytes and lower case
                9.Encode the app name and check if in payload
                10.Return True to caller,indicating app data found

                Else return False
                """
                #check if pkt has tlsclienthello
                if pkt.haslayer(TLSClientHello):
                        #retrieve the packet
                        client_hello = pkt[TLSClientHello]
                        try:
                                #check if the packet has extensions
                                if hasattr(client_hello, "ext"):
                                        #loop through extensions,since a tls pkt can have multiple extns
                                        for ext in client_hello.ext:
                                                #if tls pkt ext is same as servername retrieve the servernames
                                                if ext.name == "server_name" and ext.servernames:
                                                        #access the first index of servername since its sni or hostname
                                                        sni = ext.servernames[0].servername
                                                        #check if sni is in bytes object
                                                        if isinstance(sni,bytes):
                                                            #decode to a python string ignoring invalid/unwanted bytes
                                                            sni = sni.decode(errors="ignore")
                                                        #convert to lower case and strip leading and trailing whitespaces
                                                        sni = sni.lower().strip()
                                                        #if app name is in sni return True to caller
                                                        if self.appName in sni:
                                                               return True
                        except Exception as e:
                                print(f" SNI parsing failed: {e}")
                #this to check for app data for pkts that dont have tls layer
                if pkt.haslayer(TCP) and pkt[TCP].payload:
                        #converts the payload into raw bytes and to lower case
                        payload = bytes(pkt[TCP].payload).lower()
                        #convert the app name from string to bytes and check if app name in payload,if app is part of your traffic return True
                        if self.appName.encode() in payload:
                                return True
                return False
        def classify_flows(self):
                """
                Classify TCP flows into categories and select flows to get
                the target capture size.

                This method uses self.fow_pairs to group flows into 4
                categories based on port numbers and sni matching.

                1.tcp_443_appData_flows
                2.tcp_443_notAppData_flows
                3.tcp_80_flows
                4.tcp_other_flows

                Categorized flows are processed in priority using fallback strategy to
                build a captured pcap of size 1000kb-2000kb

                Using Greedy Algorithm:For each category flows are iteratively added until size condition is met.
                captured pcap is written to output file and iteration breaks
                """
                min_flow_size = 1_000_000
                max_flow_size = 2_000_000
                tcp_443_notAppData_flows = []
                tcp_80_flows = []
                tcp_other_flows = []
                #classify all flows into 4 seperate lists using port numbers as condition
                for ip_port, pkt_list in self.flow_pairs.items():
                        ports = [ip_port[0][1], ip_port[1][1]]
                        if any(self.sni_match(pkt) for pkt in pkt_list):
                                self.tcp_443_appData_flows.append(pkt_list)
                                self.tcp_443_appData_flow_keys.add(ip_port)
                        elif 443 in ports:
                                tcp_443_notAppData_flows.append(pkt_list)
                        elif 80 in ports:
                                tcp_80_flows.append(pkt_list)
                        else:
                                tcp_other_flows.append(pkt_list)
                #Greedy algorithm:selecting flow/s until the size condition is met
                for flow_list in [self.tcp_443_appData_flows, tcp_443_notAppData_flows, tcp_80_flows, tcp_other_flows]:
                        #if True break the loop,false means select the next flow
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
                        #if the total file size is greater than 1000kb then return True
                        if (self.total_file_size >= min_size):
                                #write the final captured pcap to captured_file_path
                                self.write_captured_file()
                                return True
                # if the total file size is greater than 1000kb then return True to caller
                if (self.total_file_size >= min_size):
                        self.write_captured_file()
                        return True
                #if total file size lesser than 1Mb return false to caller
                return False
        def write_captured_file(self):
                """
                This method will write captured pcap to captured_file_path
                Will indicate filtering complete to true and return True to break the loop
                """
                #captured pcap is stored in file path
                wrpcap(str(self.captured_file_path), self.capture_packets)

                #filtering process is complete
                self.filtering_complete = True
        def captured_pcap_to_flows(self):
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
                        captured_pcap = rdpcap(str(self.captured_file_path))
                except FileNotFoundError:
                        raise RuntimeError("captured file not found")
                #from captured packets filter only TCP packets
                captured_tcp_packets = [pkt for pkt in captured_pcap if pkt.haslayer(IP) and pkt.haslayer(TCP)]

                #process list of packets to list of flows, add to dictionary
                for pkt in captured_tcp_packets:
                        #extract packet's source and destination ip addresses
                        src,dst = pkt[IP].src, pkt[IP].dst

                        #extract packet's source and dest port numbers
                        sport,dport = pkt[TCP].sport, pkt[TCP].dport

                        #Flow-key normalization:create a flow key where (A->B and B->A)packets maps to the same flow key
                        flow_key = tuple(sorted([(src,sport),(dst,dport)]))

                        #packet matching this flow key will be appended to the list to form captured_flow_pairs
                        self.captured_flow_pairs[flow_key].append(pkt)

        def extract_flows(self):
                """
                Extract and filter flows form captured PCAP file based on sni and size

                This method iterates through captured flows, selects those containing packets
                with macthing sni

                Calculates the size of each matching flow and adds to candidate list

                Filters flows size that fall within 100Kb-1000Kb and add to single_in_range list.

                Largest flow is selected from filtered list

                Writes the selected flow to output PCAP file path

                If no flows match the sni or size criteria method will exit with no flows written

                """
                min_total = 100_000
                max_total = 1000_000
                candidate = []
                #step1:find flows that match app sni using captured pcap
                for key, flow in self.captured_flow_pairs.items():
                        #check any pkt matches sni
                        if any(self.sni_match(pkt) for pkt in flow):
                                #if yes calculate the total size of each flow
                                size = sum(len(pkt) for pkt in flow)
                                #adds key,size,flow to candidate list
                                candidate.append((key, size, flow))
                #if candidate is empty return to end of captured packets
                if not candidate:
                        print("No flows matched the sni")
                        return
                # sizes = [sz for _, sz, _ in candidate]
                flow_sizes = []
                #sizes is a list comprehension that contains size of flows
                for key,size,flow in candidate:
                        flow_sizes.append(size)
                #contains flows from candidate that meets SIZE requirement between 100kb to 1000kb
                single_in_range = [(key, size, flow) for (key, size, flow) in candidate if min_total <= size <= max_total]
                if single_in_range:
                        # pick the largest single flow
                        best_single = max(single_in_range, key=lambda x: x[1])
                        key, size, flow = best_single
                        #write that flow to output file path
                        wrpcap(str(self.output_pcap), flow)
                        print(f"Filtered PCAP: {self.output_pcap} {int(size / 1_000)} KB, 1 flow)")
                        return

                # Filter out flows that are individually oversized (> MAX_TOTAL); they are strictly rejected
                viable = [(k, s, f) for (k, s, f) in candidate if s <= max_total]
                if not viable:
                        print(f"⚠️ All candidate flows are > {max_total / 1000:.0f} KB. No suitable flows under {max_total / 1000:.0f} KB.")
                        return

                # 2) Try combinations of 2..max_flows to get total in [MIN_TOTAL, MAX_TOTAL].
                # We'll search combinations by increasing combination size (prefer fewer flows),
                # and within each size choose combination with maximal valid total.
                best_combo = None  # (total_size, [(key,size,flow), ...])
                for r in range(2, min(self.max_flows, len(viable)) + 1):
                        best_for_r = None  # (total_size, items)
                        # iterate combinations of length r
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

input_file = "C:/Users/Gowthami/Desktop/Archana_April_2026/iOS/airbnb1/ipad 9.pcap"
captured_file = "C:/Users/Gowthami/Desktop/Archana_April_2026/iOS/airbnb1/ipad 9_C.pcap"
output_filtered_file = "C:/Users/Gowthami/Desktop/Archana_April_2026/iOS/airbnb1/ipad 9_F.pcap"

app = input("Enter the app name: ").strip()
if not app:
        raise ValueError(f"App name cannot be empty.")

tcpfiltering = Tcp443filtering(input_pcap = input_file, captured_pcap = captured_file, output_pcap = output_filtered_file, app_name = app)
tcpfiltering.packets_to_flows()
tcpfiltering.classify_flows()
tcpfiltering.captured_pcap_to_flows()
tcpfiltering.extract_flows()












