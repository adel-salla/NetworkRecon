from analyzer.traffic import capture_packets, analyze_packet


def main():
    interface = input("Network interface: ")

    print("[*] Capturing packets...")

    packets = capture_packets(interface, count=20)

    for packet in packets:
        info = analyze_packet(packet)

        if info:
            print(info)


if __name__ == "__main__":
    main()