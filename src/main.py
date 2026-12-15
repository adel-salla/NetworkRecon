from analyzer.traffic import capturePackets, analyzePacket
from detection.portScan import PortScanDetector
from reports.generator import generateReport


def main():
    interface = input("Network interface: ")
    detector = PortScanDetector(threshold=10, timeWindow=10)

    alerts = []

    def processPacket(packet):
        info = analyzePacket(packet)

        if not info:
            return

        alert = detector.analyze(info)

        if alert:
            print("\n[!] PORT SCAN DETECTED!")
            print(alert)
            alerts.append(alert)

    print("[+] Monitoring network traffic... (Ctrl+C to stop)")

    try:
        capturePackets(interface, processPacket)
    except KeyboardInterrupt:
        print("\n[+] Monitoring stopped.")

    if alerts:
        report_path = generateReport(alerts)
        print(f"[+] Report generated: {report_path}")
    else:
        print("[+] No suspicious activity detected.")


if __name__ == "__main__":
    main()