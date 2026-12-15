from scapy.all import sniff, IP, TCP, UDP, ICMP


def capturePackets(interface, callback):
    sniff(iface=interface, prn=callback, store=False)

def analyzePacket(packet):
    if not packet.haslayer(IP):
        return None

    ipLayer = packet[IP]

    packetInfo = {
        "src_ip": ipLayer.src,
        "dst_ip": ipLayer.dst,
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None,
        "flags": None
    }

    if packet.haslayer(TCP):
        packetInfo["protocol"] = "TCP"
        packetInfo["src_port"] = packet[TCP].sport
        packetInfo["dst_port"] = packet[TCP].dport
        packetInfo["flags"] = str(packet[TCP].flags)

    elif packet.haslayer(UDP):
        packetInfo["protocol"] = "UDP"
        packetInfo["src_port"] = packet[UDP].sport
        packetInfo["dst_port"] = packet[UDP].dport

    elif packet.haslayer(ICMP):
        packetInfo["protocol"] = "ICMP"

    return packetInfo