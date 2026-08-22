import xml.etree.ElementTree as ET
from backend.app.schemas.scan import ScanResult, HostModel, PortModel, ServiceModel

def parse_nmap_xml(file_path: str) -> ScanResult:
    """
    Parses an Nmap XML output file and returns a structured ScanResult.
    Raises ValueError or ET.ParseError on malformed XML or invalid input.
    """
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except ET.ParseError as e:
        raise ValueError(f"Malformed XML file: {e}")
    except FileNotFoundError:
        raise ValueError(f"XML file not found: {file_path}")

    scan_result = ScanResult(hosts=[])

    for host_elem in root.findall("host"):
        # Check if host is up
        status_elem = host_elem.find("status")
        if status_elem is not None and status_elem.get("state") != "up":
            continue

        address = ""
        address_elem = host_elem.find("address")
        if address_elem is not None:
            address = address_elem.get("addr", "")

        hostname = None
        hostnames_elem = host_elem.find("hostnames")
        if hostnames_elem is not None:
            hostname_elem = hostnames_elem.find("hostname")
            if hostname_elem is not None:
                hostname = hostname_elem.get("name")

        host_model = HostModel(address=address, hostname=hostname, ports=[])

        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            for port_elem in ports_elem.findall("port"):
                port_id = int(port_elem.get("portid", 0))
                protocol = port_elem.get("protocol", "")
                
                state = "unknown"
                state_elem = port_elem.find("state")
                if state_elem is not None:
                    state = state_elem.get("state", "unknown")

                service_model = None
                service_elem = port_elem.find("service")
                if service_elem is not None:
                    service_model = ServiceModel(
                        name=service_elem.get("name"),
                        product=service_elem.get("product"),
                        version=service_elem.get("version"),
                        extrainfo=service_elem.get("extrainfo")
                    )

                host_model.ports.append(PortModel(
                    port=port_id,
                    protocol=protocol,
                    state=state,
                    service=service_model
                ))
        
        scan_result.hosts.append(host_model)

    return scan_result
