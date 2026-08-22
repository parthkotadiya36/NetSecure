import pytest
from datetime import datetime, timezone
from backend.app.database.models import Scan, ScanStatus, Host, Port, Finding, FindingSeverity
from backend.app.reporting.report_generator import generate_report

def test_generate_report_incomplete_scan():
    scan = Scan(id="123", target="10.0.0.1", scan_profile="quick", status=ScanStatus.PENDING)
    with pytest.raises(ValueError, match="Cannot generate report for an incomplete scan."):
        generate_report(scan)

def test_generate_report_success():
    scan = Scan(
        id="456", 
        target="10.0.0.1", 
        scan_profile="quick", 
        status=ScanStatus.COMPLETED,
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc)
    )
    
    port1 = Port(port=80, protocol="tcp", state="open", service="http")
    host1 = Host(address="10.0.0.1", hostname="test-server", ports=[port1])
    
    f1 = Finding(
        title="Open Port Discovered",
        description="Port is open",
        severity=FindingSeverity.INFORMATIONAL,
        evidence="Port 80 open",
        recommendation="Close if unnecessary"
    )
    
    scan.hosts = [host1]
    scan.findings = [f1]
    
    report_html = generate_report(scan)
    
    assert "NetSecure Assessment Report" in report_html
    assert "10.0.0.1" in report_html
    assert "test-server" in report_html
    assert "80/tcp" in report_html
    assert "INFORMATIONAL" in report_html
    assert "Open Port Discovered" in report_html

def test_generate_report_html_escaping():
    scan = Scan(
        id="789", 
        target="<script>alert(1)</script>", 
        scan_profile="quick", 
        status=ScanStatus.COMPLETED,
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc)
    )
    scan.hosts = []
    scan.findings = []
    
    report_html = generate_report(scan)
    
    # Ensure XSS string is escaped
    assert "<script>alert(1)</script>" not in report_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report_html
