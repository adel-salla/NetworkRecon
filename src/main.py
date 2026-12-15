from discovery.scanner import scanPorts, parsePortResults


def main():
    ip = input("Enter target IP: ")

    print("\nScanning ports...")

    xml_output = scanPorts(ip, "80-100")
    ports = parsePortResults(xml_output)

    print(f"\nFound {len(ports)} ports:\n")

    for port in ports:
        print(f"Port: {port["port"]}")
        print(f"Protocol: {port["protocol"]}")
        print(f"State: {port["state"]}")
        print(f"Service: {port["service"]}")
        print(f"Version: {port["version"]}")
        print("-" * 30)


if __name__ == "__main__":
    main()