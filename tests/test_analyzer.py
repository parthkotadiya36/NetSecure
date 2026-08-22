import pytest
from backend.app.analyzer.risk_engine import RiskEngine
from backend.app.schemas.scan import ScanResult, HostModel, PortModel, ServiceModel
from backend.app.database.models import FindingSeverity

def create_mock_scan_result(ports_data) -> ScanResult:
    """Helper to create a ScanResult with specific ports for testing."""
    ports = []
    for p_data in ports_data:
        service = None
        if p_data.get("service_name"):
            service = ServiceModel(
                name=p_data.get("service_name"),
                product=p_data.get("service_product")
            )
        
        port = PortModel(
            port=p_data["port"],
            protocol=p_data.get("protocol", "tcp"),
            state=p_data.get("state", "open"),
            service=service
        )
        ports.append(port)
        
    host = HostModel(address="192.168.1.1", ports=ports)
    return ScanResult(hosts=[host])

def test_empty_scan():
    engine = RiskEngine()
    result = ScanResult(hosts=[])
    findings = engine.analyze(result)
    assert len(findings) == 0

def test_open_port_informational():
    engine = RiskEngine()
    scan = create_mock_scan_result([{"port": 8080}])
    
    findings = engine.analyze(scan)
    assert len(findings) == 1
    f = findings[0]
    
    assert f["title"] == "Open Port Discovered"
    assert f["severity"] == FindingSeverity.INFORMATIONAL
    assert f["host_address"] == "192.168.1.1"
    assert f["port_number"] == 8080

def test_ftp_detection():
    engine = RiskEngine()
    scan = create_mock_scan_result([
        {"port": 21, "service_name": "ftp", "service_product": "vsftpd"}
    ])
    
    findings = engine.analyze(scan)
    # Open Port rule AND FTP rule
    assert len(findings) == 2
    
    ftp_finding = next(f for f in findings if "FTP" in f["title"])
    assert ftp_finding["severity"] == FindingSeverity.MEDIUM
    assert "vsftpd" in ftp_finding["evidence"]

def test_sftp_is_not_ftp():
    # SFTP shouldn't trigger the FTP insecure rule
    engine = RiskEngine()
    scan = create_mock_scan_result([
        {"port": 22, "service_name": "sftp"}
    ])
    findings = engine.analyze(scan)
    
    ftp_findings = [f for f in findings if "FTP Service Exposed" == f["title"]]
    assert len(ftp_findings) == 0

def test_telnet_detection():
    engine = RiskEngine()
    scan = create_mock_scan_result([
        {"port": 23, "service_name": "telnet"}
    ])
    
    findings = engine.analyze(scan)
    telnet_finding = next(f for f in findings if "Telnet" in f["title"])
    assert telnet_finding["severity"] == FindingSeverity.MEDIUM

def test_http_detection():
    engine = RiskEngine()
    scan = create_mock_scan_result([
        {"port": 80, "service_name": "http", "service_product": "nginx"}
    ])
    
    findings = engine.analyze(scan)
    http_finding = next(f for f in findings if "HTTP" in f["title"])
    assert http_finding["severity"] == FindingSeverity.INFORMATIONAL
    assert "nginx" in http_finding["evidence"]

def test_duplicate_prevention():
    engine = RiskEngine()
    # Mocking two identical ports (rare, but testing deduplication logic)
    scan = create_mock_scan_result([
        {"port": 21, "service_name": "ftp"},
        {"port": 21, "service_name": "ftp"}
    ])
    
    findings = engine.analyze(scan)
    ftp_findings = [f for f in findings if "FTP" in f["title"]]
    
    # Should only generate 1 FTP finding for that specific port/host
    assert len(ftp_findings) == 1

def test_missing_service_info():
    engine = RiskEngine()
    scan = create_mock_scan_result([
        {"port": 3306, "state": "open"} # No service provided
    ])
    findings = engine.analyze(scan)
    assert len(findings) == 1
    assert findings[0]["title"] == "Open Port Discovered"

def test_closed_port_no_findings():
    engine = RiskEngine()
    scan = create_mock_scan_result([
        {"port": 22, "state": "closed", "service_name": "ssh"} 
    ])
    findings = engine.analyze(scan)
    assert len(findings) == 0
