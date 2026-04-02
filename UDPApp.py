from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP, UDP, TCP
from collections import defaultdict
import SinglePacketsRemove as Sp

class UDPfiltering:
    def __init__(self, input_pcap, captured_path, filtered_path):
        self.input_pcap = input_pcap
        self.captured_file = captured_path
        self.filtered_file = filtered_path
        self.flow_pairs = defaultdict(list)
        self.total_file_size = 0
        self.capture_packets = []
        self.filtering_complete = False

    def process_packets_to_flows(self):
        """
        Process packets from PCAP file and group them into bidirectional TCP flows
        using Flow Key normalization/canonical representation/symmetry reduction
        This method reads packets from the input PCAP file using scapy.

        But if file is not found, handles FileNotFoundError is caught and RunTimeError
        is raised to stop execution.

        The packets are filtered to include TCP or UDP packets using linear scan,and flows containing
        a single packet are removed.

        Bidirectional flow is created using source/destination IP addresses and port numbers
        so that traffic between 2 end points is treated as same flow(A->B,B->A)

        Each packet is grouped into self.flow_pairs a dictionary where flow_key is a list of packets
        Raises RunTimeError if input pcap is not found.
        """
        try:
            # reads input pcap to packets
            packets = rdpcap(self.input_pcap)
        except FileNotFoundError:
            #RunTimeerror will stop execution because packets is undefined->leads to unbound local error
            raise RuntimeError("no packets")
        #filters only IP packets
        ip_packets = [pkt for pkt in packets if IP in pkt]
        #filters only tcp or udp packets
        udp_tcp_packets = [pkt for pkt in ip_packets if TCP in pkt or UDP in pkt]
        # calls method to remove single packets in tcp packets
        udp_non_single_packets = Sp.SinglePacketsRemoval().removeSinglePackets(udp_tcp_packets)
        for packet in udp_non_single_packets:
            # extract packet's source and destination ip addresses
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            if packet.haslayer(UDP):
                #extract packet's source and dest port numbers
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            elif packet.haslayer(TCP):
                #extract packet's source and dest port numbers
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            else:
                continue
            # create a ip port pair where (A->B and B->A) maps to the same ip port pair
            ip_port_pairs = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
            # packet matching this ip port pair will be appended to the list
            self.flow_pairs[ip_port_pairs].append(packet)

    def capture_flows(self):
        """
        Classify TCP flows into categories and select flows to get
        the target capture size.

        This method uses self.fow_pairs to group flows into 4
        categories based on port numbers and sni matching.

        1.udp_high_port_flows
        2.udp_443_80_flows
        3.tcp_flows

        Categorized flows are processed in priority using fallback strategy to
        build a captured pcap of size 1000kb-2000kb

        Using Greedy Algorithm:For each category flows are iteratively added until size condition is met.
        captured pcap is written to output file and iteration breaks
        """
        min_flow_size = 1_000_000
        max_flow_size = 2_000_000

        udp_high_port_flows = []
        udp_443_80_flows = []
        tcp_flows = []

        #classify all flows into 4 seperate lists using port numbers as condition
        for ip_port, pkt_list in self.flow_pairs.items():
            #extarct only port numbers from dictionary keys
            ports = [ip_port[0][1],ip_port[1][1]]
            # Check if it's a high port UDP flow
            if all(pkt.haslayer(UDP) for pkt in pkt_list):
                if 80 in ports or 443 in ports:
                    udp_443_80_flows.append(pkt_list)
                else:
                    udp_high_port_flows.append(pkt_list)
            elif all(pkt.haslayer(TCP)for pkt in pkt_list):
                tcp_flows.append(pkt_list)

        #Greedy Algorithm:Fallback strategy
        if self.capture_file_size(udp_high_port_flows, min_flow_size, max_flow_size):
            return
        if self.total_file_size < min_flow_size:
            if self.capture_file_size(udp_443_80_flows, min_flow_size, max_flow_size):
                return
        if self.total_file_size < min_flow_size:
            self.capture_file_size(tcp_flows, min_flow_size, max_flow_size)
    def capture_file_size(self, list_of_flows,min_size,max_size):
        """
        Accumulate flows until captured file size falls within target range
        and write the captured packets as final pcap.

        This method iterates through a list of flows selectively adds them
        to self.capture_packets ensuring flows less than 1Mb and total file
        size does not exceed 2Mb

        Flows are added incrementally until the total size reaches 1Mb or greater and
        captured pcap is written to captured file path and loop breaks
        """
        max_single_flow_size = 1_000_000

        if self.filtering_complete:
            return True
        for flow in list_of_flows:
            #calculate the sum of len of eack packet
            flow_size = sum(len(pkt) for pkt in flow)
            #if flow size is greater than 1Mb skip the flow
            if flow_size > max_single_flow_size:
                continue
            #if the flow size is greater than 2000KB skip the flow
            if flow_size > max_size:
                continue
            #if the total flow size plus flow size is greater than 2000KB skip the flow
            if self.total_file_size + flow_size > max_size:
                continue
            #extend the flow to the list
            self.capture_packets.extend(flow)
            #add the size to total size
            self.total_file_size+=flow_size
            #if total size meets criteria between 1000kb to 2000kb
            if (self.total_file_size > min_size) and (self.total_file_size < max_size):
                #write captured pcap to path
                wrpcap(self.captured_file, self.capture_packets)
                #method to convert list of packets to dictionary of flows
                self.convert_packets_to_flows(self.capture_packets)
                return True
        # if total size meets criteria between 1000kb to 2000kb
        if (self.total_file_size > min_size) and (self.total_file_size < max_size):
            #write captured pcap to path
            wrpcap(self.captured_file, self.capture_packets)
            # method to convert list of packets to dictionary of flows
            self.convert_packets_to_flows(self.capture_packets)
            return True
        #if total file size is less than 1000kb then return to caller to pick the next flow
        return False
    def convert_packets_to_flows(self,packets):
        """
        Convert a list of packets into bidirectional UDP flows.
        This method iterates through the captured pcap and filters only packets
        that contain both IP and UDP layers. It excludes packets where either
        source or destination port is 80 or 443.

        For each valid packet, a bidirectional flow key is created using the
        source/destination IP addresses and port numbers. The key is normalized
        using sorting so that traffic in both directions (A→B and B→A) maps to the
        same flow

        Packets are grouped into a dictionary where:

        Dictionary is sorted in descending order based on the
        destination port and new dictionary is created.

        New dictionary values are passed to the
        filtered_file_size method to extract filtered file.
        """
        packets_to_flow_pairs = defaultdict(list)
        if self.filtering_complete:
            return
        for pkt in packets:
            if pkt.haslayer(IP) and pkt.haslayer(UDP):
                # extract packet's source and destination ip addresses
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                # extract packet's source and dest port numbers
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
                #if 443 or 80 in ports skip the flow
                if 443 in [src_port,dst_port] or 80 in [src_port,dst_port]:
                    continue
                #create a flow key where (A->B and B->A) maps to the same flow key
                ip_port_pairs = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
                # packet matching this flow key will be appended to the list in dictionary
                packets_to_flow_pairs[ip_port_pairs].append(pkt)
                #sorting udp highest port
        sorted_pairs = dict(sorted(packets_to_flow_pairs.items(),key=lambda item: item[0][1][1],reverse=True))
        #calculate the filtered file size using sorted pairs dictionary of values
        self.filtered_file_size(sorted_pairs.values())
    def filtered_file_size(self,flows_list):
        """
            Select and write a UDP flow whose size falls within a target range.

            This method iterates through a list of flows (each flow being a list of packets),
            calculates the size of each flow, and selects the first flow whose total size
            is between 100 KB and 1000 KB.

            Once a suitable flow is found:
                - The flow is added to the filtered packet list
                - The packets are written to the output PCAP file
                - The filtering process is marked as complete
                - The method exits immediately

            If no flow satisfies the size constraint, a message is printed.
            """
        min_filtered_size = 100_000
        max_filtered_size = 1_000_000
        filtered_packet = []

        for flow in flows_list:
            #flow size of each flow is calculated
            filtered_file_size = sum(len(pkt) for pkt in flow)
            #checks if flow size is between 100kb and 1000kb
            if (filtered_file_size > min_filtered_size) and (filtered_file_size < max_filtered_size):
                filtered_packet.append(flow)
                wrpcap(self.filtered_file,filtered_packet)
                self.filtering_complete = True
                return
        print("Not enough flows found for filtered file.")

input_file = "D:/Archana/Archana_April_2026/Android/vsee1/Moto_G64.pcap"
captured_file = "D:/Archana/Archana_April_2026/Android/vsee1/Moto_G64_C.pcap"
filtered_file = "D:/Archana/Archana_April_2026/Android/vsee1/Moto_G64_F.pcap"

udpfiltering = UDPfiltering(input_pcap=input_file, captured_path=captured_file, filtered_path=filtered_file)
udpfiltering.process_packets_to_flows()
udpfiltering.capture_flows()