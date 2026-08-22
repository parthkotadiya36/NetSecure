import os
from sqlalchemy.orm import Session
from backend.app.scanner.nmap_runner import NmapRunner
from backend.app.scanner.xml_parser import parse_nmap_xml
from backend.app.schemas.scan import ScanResult
from backend.app.database.repositories import save_scan_result, save_findings
from backend.app.analyzer.risk_engine import RiskEngine

class ScanService:
    def __init__(self, data_dir: str = "data"):
        self.runner = NmapRunner(data_dir=data_dir)
        self.risk_engine = RiskEngine()

    def execute_scan(self, db: Session, scan_id: str, target: str, profile: str) -> ScanResult:
        """
        Coordinates the scanning process: validation -> execution -> parsing -> db save -> analysis -> db findings -> cleanup.
        Raises ValueError if there are issues.
        """
        success, xml_path, error_msg = self.runner.run_scan(target, profile)
        
        if not success:
            raise ValueError(f"Scan failed: {error_msg}")

        try:
            # Parse the XML
            scan_result = parse_nmap_xml(xml_path)
            
            # Save to Database and get mapping
            mapping = save_scan_result(db, scan_id, scan_result)

            # Analyze for risks
            findings = self.risk_engine.analyze(scan_result)

            # Save findings
            save_findings(db, scan_id, findings, mapping)
        except Exception as e:
            # Clean up the file if parsing or saving fails
            if os.path.exists(xml_path):
                os.remove(xml_path)
            raise ValueError(f"Failed to process or save scan results: {str(e)}")

        # Clean up the temporary XML file after successful parsing and saving
        if os.path.exists(xml_path):
            os.remove(xml_path)

        return scan_result
