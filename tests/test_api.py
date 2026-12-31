import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch

from backend.app.main import app
from backend.app.database.database import Base, get_db
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Setup test database
SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"
engine = create_engine(
    SQLALCHEMY_DATABASE_URL, 
    connect_args={"check_same_thread": False},
    poolclass=StaticPool
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base.metadata.create_all(bind=engine)

def override_get_db():
    try:
        db = TestingSessionLocal()
        yield db
    finally:
        db.close()

client = TestClient(app)

# Clean DB before each test
@pytest.fixture(autouse=True)
def clean_db(monkeypatch):
    monkeypatch.setitem(app.dependency_overrides, get_db, override_get_db)
    # Fail closed if a future test accidentally dispatches an external process.
    def block_external(*args, **kwargs):
        pytest.fail("API tests must supply fixture results, never run external tools")

    monkeypatch.setattr("backend.app.scanner.nmap_runner.NmapRunner.run_scan", block_external)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

@pytest.fixture
def saved_id():
    """Seed read-only endpoint tests directly. Never dispatch background work."""
    from backend.app.database.models import Scan, ScanStatus

    with TestingSessionLocal() as db:
        db.add(Scan(id="saved", target="10.0.0.1", scan_profile="quick",
                    status=ScanStatus.COMPLETED))
        db.commit()
    return "saved"


def test_health_check():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "NetSecure Backend"}

def test_create_scan_success():
    with patch("backend.app.api.routes.scans.run_scan_background") as mock_background:
        response = client.post("/api/scans/", json={
            "target": "192.168.1.1",
            "scan_profile": "quick",
            "authorize": True
        })
        assert response.status_code == 202
        data = response.json()
        assert "id" in data
        assert data["target"] == "192.168.1.1"
        assert data["status"] == "PENDING"
        
        # Verify background task was called
        assert mock_background.called

def test_create_scan_invalid_target():
    response = client.post("/api/scans/", json={
        "target": "127.0.0.1; rm -rf /",
        "scan_profile": "quick",
        "authorize": True
    })
    assert response.status_code == 400
    assert "Invalid target" in response.json()["detail"]

def test_create_scan_invalid_profile():
    response = client.post("/api/scans/", json={
        "target": "192.168.1.1",
        "scan_profile": "hacker_mode",
        "authorize": True
    })
    assert response.status_code == 400
    assert "Invalid scan profile" in response.json()["detail"]

def test_create_scan_unauthorized():
    response = client.post("/api/scans/", json={
        "target": "192.168.1.1",
        "scan_profile": "quick",
        "authorize": False
    })
    assert response.status_code == 400
    assert "explicitly authorize" in response.json()["detail"]

def test_get_scan_list(saved_id):
    response = client.get("/api/scans/")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) == 1
    assert data[0]["id"] == saved_id
    assert data[0]["target"] == "10.0.0.1"


def test_get_scan_by_id(saved_id):
    response = client.get(f"/api/scans/{saved_id}")
    assert response.status_code == 200
    assert response.json()["id"] == saved_id


def test_get_scan_not_found():
    response = client.get("/api/scans/invalid-id")
    assert response.status_code == 404


def test_delete_scan(saved_id):
    response = client.delete(f"/api/scans/{saved_id}")
    assert response.status_code == 204
    get_res = client.get(f"/api/scans/{saved_id}")
    assert get_res.status_code == 404


def test_get_scan_findings(saved_id):
    response = client.get(f"/api/scans/{saved_id}/findings")
    assert response.status_code == 200
    assert response.json() == []


def test_get_scan_report_not_found():
    response = client.get("/api/scans/invalid-id/report")
    assert response.status_code == 404

def test_get_scan_report_pending():
    with patch("backend.app.api.routes.scans.run_scan_background"):
        res = client.post("/api/scans/", json={"target": "10.0.0.1", "scan_profile": "quick", "authorize": True})
        scan_id = res.json()["id"]

        # At this point, scan is pending because background task is mocked/not finished
        response = client.get(f"/api/scans/{scan_id}/report")
        assert response.status_code == 400
        assert "incomplete scan" in response.json()["detail"]

def test_get_scan_report_running():
    # Insert dummy scan manually
    from backend.app.database.models import Scan, ScanStatus
    db = next(override_get_db())
    scan_id = "test-running-scan-id"
    scan = Scan(id=scan_id, target="10.0.0.1", scan_profile="quick", status=ScanStatus.RUNNING)
    db.add(scan)
    db.commit()

    response = client.get(f"/api/scans/{scan_id}/report")
    assert response.status_code == 400
    assert "incomplete scan" in response.json()["detail"]

def test_get_scan_report_completed():
    with patch("backend.app.api.routes.scans.run_scan_background"):
        res = client.post("/api/scans/", json={"target": "10.0.0.1", "scan_profile": "quick", "authorize": True})
        scan_id = res.json()["id"]

        # Manually update scan status in DB to COMPLETED for this test
        from backend.app.database.models import Scan, ScanStatus
        db = next(override_get_db())
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        scan.status = ScanStatus.COMPLETED
        db.commit()

        response = client.get(f"/api/scans/{scan_id}/report")
        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "NetSecure Assessment Report" in response.text

import shutil
import tempfile
import os

@patch("backend.app.scanner.nmap_runner.NmapRunner.run_scan")
def test_full_integration_workflow(mock_run_scan):
    # Setup mock to return a TEMPORARY copy of the sample XML so it doesn't get deleted
    sample_xml = os.path.join("tests", "fixtures", "sample_nmap.xml")
    temp_fd, temp_path = tempfile.mkstemp(suffix=".xml")
    os.close(temp_fd)
    shutil.copy(sample_xml, temp_path)
    
    mock_run_scan.return_value = (True, temp_path, "")

    res = client.post("/api/scans/", json={
        "target": "192.168.1.100",
        "scan_profile": "service_detection",
        "authorize": True
    })
    
    assert res.status_code == 202
    scan_id = res.json()["id"]

    # Verify scan is COMPLETED
    get_res = client.get(f"/api/scans/{scan_id}")
    assert get_res.status_code == 200
    scan_data = get_res.json()
    assert scan_data["status"] == "COMPLETED"
    assert scan_data["target"] == "192.168.1.100"
    
    assert len(scan_data["hosts"]) == 1
    host = scan_data["hosts"][0]
    assert host["address"] == "192.168.1.100"
    assert len(host["ports"]) == 4

    findings_res = client.get(f"/api/scans/{scan_id}/findings")
    assert findings_res.status_code == 200
    findings = findings_res.json()
    assert len(findings) > 0

    report_res = client.get(f"/api/scans/{scan_id}/report")
    assert report_res.status_code == 200
    assert "text/html" in report_res.headers["content-type"]
    assert "NetSecure Assessment Report" in report_res.text
    
    mock_run_scan.assert_called_once_with("192.168.1.100", "service_detection")
