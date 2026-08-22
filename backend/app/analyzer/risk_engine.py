from typing import List, Dict, Any
from backend.app.schemas.scan import ScanResult
from backend.app.analyzer.rules import ACTIVE_RULES

class RiskEngine:
    def __init__(self, rules=None):
        self.rules = rules if rules is not None else ACTIVE_RULES

    def analyze(self, scan_result: ScanResult) -> List[Dict[str, Any]]:
        """
        Analyzes a parsed ScanResult and returns a list of finding dictionaries.
        Findings include reference keys (host_address, port) so they can be mapped to DB IDs later.
        """
        findings = []

        for host in scan_result.hosts:
            for port in host.ports:
                for rule in self.rules:
                    if rule.evaluate(host, port):
                        finding = {
                            "title": rule.title,
                            "description": rule.description,
                            "severity": rule.severity,
                            "evidence": rule.get_evidence(host, port),
                            "recommendation": rule.recommendation,
                            "host_address": host.address,
                            "port_number": port.port,
                            "protocol": port.protocol,
                        }
                        
                        # Deduplication check: Avoid adding the same rule for the same port twice
                        is_duplicate = any(
                            f["title"] == finding["title"] and 
                            f["host_address"] == finding["host_address"] and 
                            f["port_number"] == finding["port_number"]
                            for f in findings
                        )
                        
                        if not is_duplicate:
                            findings.append(finding)

        return findings
