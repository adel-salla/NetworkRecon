# NetRecon

A Python-based network reconnaissance and suspicious activity detection tool.

NetRecon is a learning project focused on network discovery, traffic analysis, and detecting potentially suspicious network activity.

## Features

- **Network Discovery:** Discover active devices on a network using Nmap.
- **Port Scanning:** Scan target devices for open ports and identify running services.
- **Packet Capture:** Capture live network traffic using Scapy.
- **Traffic Analysis:** Extract information from captured packets, including source and destination IPs, protocols, ports, and TCP flags.
- **Port Scan Detection:** Detect potential TCP SYN port scans by monitoring requests to multiple destination ports.
- **Alert Generation:** Generate JSON reports containing detected suspicious activity.

## Technologies

- Python
- Nmap
- Scapy
- SQLite (not currently used)
- JSON

## Project Structure

```text
NetRecon/
├── src/
│   ├── analyzer/
│   │   └── traffic.py
│   ├── detection/
│   │   └── port_scan.py
│   ├── discovery/
│   │   └── scanner.py
│   ├── reports/
│   │   └── generator.py
│   └── main.py
├── reports/
├── requirements.txt
└── README.md
```

## Requirements

- Python 3
- Nmap
- Linux operating system (for the current packet capture implementation)

## Installation

Clone the repository:

```bash
git clone <repository-url>
cd NetRecon
```

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Install Nmap:

```bash
sudo apt install nmap
```

## Usage

Run NetRecon with elevated privileges because packet capture requires access to raw network sockets:

```bash
sudo ./venv/bin/python src/main.py
```

Enter the network interface you want to monitor when prompted.

NetRecon will continuously capture and analyze network traffic until stopped with `Ctrl+C`.

If suspicious activity is detected, an alert will be displayed and saved in a JSON report under the `reports/` directory.

## Detection Mechanism

The current detection mechanism focuses on TCP SYN port scans.

It monitors TCP SYN packets and tracks the destination ports targeted by each source IP.

A potential port scan is reported when:

- A source IP targets at least 10 distinct ports.
- The attempts occur within a 10-second time window.

Repeated alerts for the same source-target pair are suppressed during the configured detection window.

These thresholds can be adjusted in `PortScanDetector`.

## Security Notice

NetRecon is intended for educational purposes and authorized network monitoring.

Only scan and monitor networks and devices you own or have explicit permission to test.

## Project Status

NetRecon is under development. Additional detection mechanisms, improved traffic analysis, and reporting capabilities may be added in future iterations.