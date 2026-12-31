import uuid
import datetime
from typing import List
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from backend.app.database.database import get_db
from backend.app.database.models import Scan, ScanStatus
from backend.app.database.repositories import create_scan
from backend.app.schemas.api import ScanRequest, ScanResponse, ScanSummaryResponse, FindingResponse, DriftResponse
from backend.app.reporting.report_generator import generate_report
from backend.app.scanner.nmap_runner import validate_target, SCAN_PROFILES
from backend.app.services.scan_service import ScanService
from backend.app.services.history import report_drift

router = APIRouter()
scan_service = ScanService()

def run_scan_background(scan_id: str, target: str, profile: str, db: Session):
    """Background task to run the scan and handle status updates."""
    # Retrieve the scan from the DB inside this session
    db_scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not db_scan:
        return

    db_scan.status = ScanStatus.RUNNING
    db.commit()

    try:
        scan_service.execute_scan(db, scan_id, target, profile)
        db_scan.status = ScanStatus.COMPLETED
    except ValueError as e:
        db_scan.status = ScanStatus.FAILED
        db_scan.error_message = str(e)
    except Exception as e:
        db_scan.status = ScanStatus.FAILED
        db_scan.error_message = "An unexpected error occurred during the scan."
    finally:
        db_scan.completed_at = datetime.datetime.now(datetime.timezone.utc)
        db.commit()

@router.post("/", response_model=ScanResponse, status_code=202)
def create_new_scan(request: ScanRequest, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    if not request.authorize:
        raise HTTPException(status_code=400, detail="You must explicitly authorize this scan.")
        
    if not validate_target(request.target):
        raise HTTPException(status_code=400, detail="Invalid target format. Only IPv4 or strict hostnames allowed.")

    if request.scan_profile not in SCAN_PROFILES:
        raise HTTPException(status_code=400, detail=f"Invalid scan profile. Allowed: {list(SCAN_PROFILES.keys())}")

    scan_id = uuid.uuid4().hex
    # Create the pending scan in the database
    db_scan = create_scan(db, scan_id, request.target, request.scan_profile)

    # Launch background execution
    background_tasks.add_task(run_scan_background, scan_id, request.target, request.scan_profile, db)

    return db_scan

@router.get("/", response_model=List[ScanSummaryResponse])
def list_scans(db: Session = Depends(get_db)):
    scans = db.query(Scan).order_by(Scan.started_at.desc()).all()
    return scans

@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    db_scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not db_scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return db_scan

@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: str, db: Session = Depends(get_db)):
    db_scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not db_scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    db.delete(db_scan)
    db.commit()
    return None

@router.get("/{scan_id}/findings", response_model=List[FindingResponse])
def get_scan_findings(scan_id: str, db: Session = Depends(get_db)):
    db_scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not db_scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return [
        {
            "id": f.id,
            "title": f.title,
            "severity": f.severity.value,
            "description": f.description,
            "evidence": f.evidence,
            "recommendation": f.recommendation
        } for f in db_scan.findings
    ]

@router.get("/{scan_id}/report", response_class=HTMLResponse)
def get_scan_report(scan_id: str, db: Session = Depends(get_db)):
    db_scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not db_scan:
        raise HTTPException(status_code=404, detail="Scan not found")
        
    if db_scan.status != ScanStatus.COMPLETED:
        raise HTTPException(status_code=400, detail="Cannot generate report for an incomplete scan.")
        
    try:
        report_html = generate_report(db_scan)
        return report_html
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to generate report.")


@router.get("/{scan_id}/drift", response_model=DriftResponse)
def get_report_drift(scan_id: str, db: Session = Depends(get_db)):
    """Compare an existing report with earlier reports for the same target and profile."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status != ScanStatus.COMPLETED or scan.started_at is None:
        raise HTTPException(status_code=409, detail="A completed, dated report is required.")
    result = report_drift(db, scan)
    if result is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result
