from scapy.layers.inet import IP,TCP,UDP
from collections import defaultdict

class SinglePacketsRemoval:
    @staticmethod
    def removeSinglePackets(packets):
        """
        Packets are grouped into bidirectional IP-port flows using a dictionary.

        This method extracts source/destination IP addresses and port numbers,
        creates normalized flow keys, and groups packets accordingly.

        Length of packet list greater than 10 are added to a new list and returned to the caller.
        """
        ip_port_pairs = defaultdict(list)
        for pkt in packets:
            #extract ip address
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            if pkt.haslayer(TCP):
                #extract TCP port numbers
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
            elif pkt.haslayer(UDP):
                #extract UDP port numbers
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
            else:
                continue
            # create a flow key where (A->B and B->A) maps to the same flow key
            ip_pairs = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
            # packet matching this flow key will be appended to the list
            ip_port_pairs[ip_pairs].append(pkt)
        #remove single packets
        non_single_packets = []
        for index, pkt_list in ip_port_pairs.items():
            #check if the length of pkt_list is greater than or equal to 10
            if len(pkt_list) >= 10:
                #extend the list to nonsingle packets
                non_single_packets.extend(pkt_list)
        return non_single_packets
