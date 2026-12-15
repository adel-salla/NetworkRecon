from collections import defaultdict
import time


class PortScanDetector:
    def __init__(self, threshold=10, timeWindow=10):
        self.threshold = threshold
        self.timeWindow = timeWindow
        self.connections = defaultdict(list)
        self.alerted = {}

    def analyze(self, packetInfo):
        if packetInfo is None:
            return None

        if packetInfo["protocol"] != "TCP" or packetInfo["flags"] != "S":
            return None

        source = packetInfo["src_ip"]
        destination = packetInfo["dst_ip"]
        port = packetInfo["dst_port"]

        currentTime = time.time()
        key = (source, destination)

        self.connections[key] = [
            (timestamp, scannedPort)
            for timestamp, scannedPort in self.connections[key]
            if currentTime - timestamp <= self.timeWindow
        ]

        self.connections[key].append((currentTime, port))

        uniquePorts = {
            scannedPort
            for timestamp, scannedPort in self.connections[key]
        }

        if len(uniquePorts) >= self.threshold:
            lastAlert = self.alerted.get(key)

            if lastAlert is not None and currentTime - lastAlert <= self.timeWindow:
                return None

            self.alerted[key] = currentTime

            return {
                "type": "PORT_SCAN",
                "source_ip": source,
                "target_ip": destination,
                "ports_scanned": len(uniquePorts),
                "timestamp": currentTime
            }

        return None