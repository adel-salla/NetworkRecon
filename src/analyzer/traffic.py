from scapy.all import sniff, IP, TCP, UDP, ICMP


def capturePackets(interface, count=20):
    packets = sniff(
        iface=interface,
        count=count
    )

    return packets


def analyzePacket(packet):
    if not packet.haslayer(IP):
        return None

    ip_layer = packet[IP]

    packet_info = {
        "src_ip": ip_layer.src,
        "dst_ip": ip_layer.dst,
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None
    }

    if packet.haslayer(TCP):
        packet_info["protocol"] = "TCP"
        packet_info["src_port"] = packet[TCP].sport
        packet_info["dst_port"] = packet[TCP].dport

    elif packet.haslayer(UDP):
        packet_info["protocol"] = "UDP"
        packet_info["src_port"] = packet[UDP].sport
        packet_info["dst_port"] = packet[UDP].dport

    elif packet.haslayer(ICMP):
        packet_info["protocol"] = "ICMP"

    return packet_info