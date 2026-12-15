import subprocess
import xml.etree.ElementTree as ET

def scanNetwork(subnet):
    command = ("sudo", "nmap", "-sn", "-oX", "-", subnet)
    
    xmlOutput = subprocess.run(command, capture_output=True, text=True)

    if xmlOutput.returncode != 0:
        raise RuntimeError(xmlOutput.stderr)
    else:
        return xmlOutput.stdout

def parseScanResults(xmlOutput):
    root = ET.fromstring(xmlOutput)

    devices = []

    for host in root.findall("host"):
        device = {
            "ip": None,
            "mac": None,
            "hostname": None,
        }

        for address in host.findall("address"):
            addrType = address.get("addrtype")

            if addrType == "ipv4":
                device["ip"] = address.get("addr")
            elif addrType == "mac":
                device["mac"] = address.get("addr")

        hostName = host.find("hostnames/hostname")

        if hostName is not None:
            device["hostname"] = hostName.get("name")
        
        if device["ip"] is not None:
            devices.append(device)
    
    return devices

def scanPorts(ip, ports="1-1024"):
    command = ("sudo", "nmap", "-sV", "-p", ports, "-oX", "-", ip)

    xmlOutput = subprocess.run(command, capture_output=True, text=True)

    if xmlOutput.returncode != 0:
        raise RuntimeError(xmlOutput.stderr)
    else:
        return xmlOutput.stdout

def parsePortResults(xml_output):
    root = ET.fromstring(xml_output)
    ports = []

    for host in root.findall("host"):
        for port in host.findall("ports/port"):
            state = port.find("state")
            service = port.find("service")

            port_info = {
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": state.get("state") if state is not None else None,
                "service": service.get("name") if service is not None else None,
                "version": None
            }

            if service is not None:
                product = service.get("product")
                version = service.get("version")

                if product:
                    port_info["version"] = product

                    if version:
                        port_info["version"] += f" {version}"

            ports.append(port_info)

    return ports