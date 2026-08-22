import pytest
import os
from backend.app.scanner.xml_parser import parse_nmap_xml
from backend.app.schemas.scan import ScanResult

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "sample_nmap.xml")

def test_parse_valid_xml():
    result = parse_nmap_xml(FIXTURE_PATH)
    
    assert isinstance(result, ScanResult)
    # The fixture has one "up" host and one "down" host, so only 1 should be parsed
    assert len(result.hosts) == 1
    
    host = result.hosts[0]
    assert host.address == "192.168.1.100"
    assert host.hostname == "lab-server.local"
    assert len(host.ports) == 4

def test_parse_ports_and_services():
    result = parse_nmap_xml(FIXTURE_PATH)
    host = result.hosts[0]
    
    # Port 22 - SSH
    port_22 = next((p for p in host.ports if p.port == 22), None)
    assert port_22 is not None
    assert port_22.protocol == "tcp"
    assert port_22.state == "open"
    assert port_22.service is not None
    assert port_22.service.name == "ssh"
    assert port_22.service.product == "OpenSSH"
    assert port_22.service.version == "8.2p1 Ubuntu 4ubuntu0.5"
    assert port_22.service.extrainfo == "Ubuntu Linux; protocol 2.0"

    # Port 80 - HTTP (no extrainfo)
    port_80 = next((p for p in host.ports if p.port == 80), None)
    assert port_80 is not None
    assert port_80.service.product == "nginx"
    assert port_80.service.extrainfo is None

    # Port 443 - Closed
    port_443 = next((p for p in host.ports if p.port == 443), None)
    assert port_443 is not None
    assert port_443.state == "closed"
    assert port_443.service is None

    # Port 3306 - MySQL (missing product/version)
    port_3306 = next((p for p in host.ports if p.port == 3306), None)
    assert port_3306 is not None
    assert port_3306.service.name == "mysql"
    assert port_3306.service.product is None
    assert port_3306.service.version is None

def test_parse_file_not_found():
    with pytest.raises(ValueError, match="not found"):
        parse_nmap_xml("nonexistent_file.xml")

def test_parse_malformed_xml(tmp_path):
    malformed_file = tmp_path / "bad.xml"
    malformed_file.write_text("<nmaprun><host></nmaprun>") # missing closing host tag
    
    with pytest.raises(ValueError, match="Malformed XML"):
        parse_nmap_xml(str(malformed_file))

def test_parse_empty_file(tmp_path):
    empty_file = tmp_path / "empty.xml"
    empty_file.write_text("")
    
    with pytest.raises(ValueError, match="Malformed XML"):
        parse_nmap_xml(str(empty_file))
