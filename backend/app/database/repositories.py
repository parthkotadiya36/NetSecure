from sqlalchemy.orm import Session
from backend.app.database.models import Scan, Host, Port, Finding
from backend.app.schemas.scan import ScanResult

def create_scan(db: Session, scan_id: str, target: str, scan_profile: str) -> Scan:
    """Creates a new scan record with PENDING status."""
    db_scan = Scan(id=scan_id, target=target, scan_profile=scan_profile)
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)
    return db_scan

def get_scan(db: Session, scan_id: str) -> Scan:
    """Retrieves a scan by ID."""
    return db.query(Scan).filter(Scan.id == scan_id).first()

def save_scan_result(db: Session, scan_id: str, scan_result: ScanResult) -> dict:
    """
    Saves the parsed ScanResult (hosts and ports) to the database.
    Links them to the given scan_id.
    Returns a mapping of {(host_address, port_number): db_port.id, (host_address, None): db_host.id}
    """
    scan = get_scan(db, scan_id)
    if not scan:
        raise ValueError(f"Scan with id {scan_id} not found.")

    mapping = {}

    for host_model in scan_result.hosts:
        db_host = Host(
            scan_id=scan.id,
            address=host_model.address,
            hostname=host_model.hostname
        )
        db.add(db_host)
        db.flush() # Flush to get the db_host.id
        mapping[(host_model.address, None)] = db_host.id

        for port_model in host_model.ports:
            db_port = Port(
                host_id=db_host.id,
                port=port_model.port,
                protocol=port_model.protocol,
                state=port_model.state,
                service=port_model.service.name if port_model.service else None,
                product=port_model.service.product if port_model.service else None,
                version=port_model.service.version if port_model.service else None,
                extrainfo=port_model.service.extrainfo if port_model.service else None
            )
            db.add(db_port)
            db.flush()
            mapping[(host_model.address, port_model.port)] = db_port.id
            
    db.commit()
    return mapping

def save_findings(db: Session, scan_id: str, findings: list, mapping: dict) -> None:
    """
    Saves generated findings to the database using the mapping to resolve host_id and port_id.
    """
    for f in findings:
        host_id = mapping.get((f["host_address"], None))
        port_id = mapping.get((f["host_address"], f["port_number"]))

        db_finding = Finding(
            scan_id=scan_id,
            host_id=host_id,
            port_id=port_id,
            title=f["title"],
            description=f["description"],
            severity=f["severity"],
            evidence=f["evidence"],
            recommendation=f["recommendation"]
        )
        db.add(db_finding)
        
    db.commit()
