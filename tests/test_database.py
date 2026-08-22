import pytest
import uuid
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.app.database.database import Base
from backend.app.database.models import Scan, Host, Port, ScanStatus, FindingSeverity
from backend.app.database.repositories import create_scan, get_scan, save_scan_result
from backend.app.schemas.scan import ScanResult, HostModel, PortModel, ServiceModel

# Create an in-memory SQLite database for testing
SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

@pytest.fixture(scope="function")
def db_session():
    # Create tables
    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        # Drop tables after test
        Base.metadata.drop_all(bind=engine)

def test_create_and_get_scan(db_session):
    scan_id = uuid.uuid4().hex
    target = "192.168.1.1"
    profile = "quick"

    scan = create_scan(db_session, scan_id, target, profile)
    assert scan.id == scan_id
    assert scan.target == target
    assert scan.scan_profile == profile
    assert scan.status == ScanStatus.PENDING

    retrieved_scan = get_scan(db_session, scan_id)
    assert retrieved_scan is not None
    assert retrieved_scan.id == scan_id

def test_save_scan_result(db_session):
    scan_id = uuid.uuid4().hex
    create_scan(db_session, scan_id, "10.0.0.1", "service_detection")

    # Create mock parsed data
    mock_service = ServiceModel(name="http", product="nginx", version="1.18.0", extrainfo="Ubuntu")
    mock_port = PortModel(port=80, protocol="tcp", state="open", service=mock_service)
    mock_host = HostModel(address="10.0.0.1", hostname="web.local", ports=[mock_port])
    mock_scan_result = ScanResult(hosts=[mock_host])

    save_scan_result(db_session, scan_id, mock_scan_result)

    # Verify persistence
    scan = get_scan(db_session, scan_id)
    assert len(scan.hosts) == 1
    
    saved_host = scan.hosts[0]
    assert saved_host.address == "10.0.0.1"
    assert saved_host.hostname == "web.local"
    assert len(saved_host.ports) == 1

    saved_port = saved_host.ports[0]
    assert saved_port.port == 80
    assert saved_port.protocol == "tcp"
    assert saved_port.state == "open"
    assert saved_port.service == "http"
    assert saved_port.product == "nginx"
    assert saved_port.version == "1.18.0"
    assert saved_port.extrainfo == "Ubuntu"

def test_save_scan_result_invalid_scan_id(db_session):
    mock_scan_result = ScanResult(hosts=[])
    with pytest.raises(ValueError, match="not found"):
        save_scan_result(db_session, "nonexistent_id", mock_scan_result)

def test_save_findings(db_session):
    scan_id = uuid.uuid4().hex
    create_scan(db_session, scan_id, "10.0.0.1", "service_detection")

    # Create mock parsed data
    mock_port = PortModel(port=21, protocol="tcp", state="open")
    mock_host = HostModel(address="10.0.0.1", ports=[mock_port])
    mock_scan_result = ScanResult(hosts=[mock_host])

    mapping = save_scan_result(db_session, scan_id, mock_scan_result)
    
    findings = [{
        "title": "FTP Exposed",
        "description": "FTP exposed",
        "severity": FindingSeverity.MEDIUM,
        "evidence": "port 21 open",
        "recommendation": "Use SFTP",
        "host_address": "10.0.0.1",
        "port_number": 21
    }]

    from backend.app.database.repositories import save_findings
    save_findings(db_session, scan_id, findings, mapping)

    scan = get_scan(db_session, scan_id)
    assert len(scan.findings) == 1
    assert scan.findings[0].title == "FTP Exposed"
    assert scan.findings[0].severity == FindingSeverity.MEDIUM
