from typing import Optional
from backend.app.database.models import FindingSeverity

class Rule:
    def __init__(self, rule_id: str, title: str, description: str, severity: FindingSeverity, recommendation: str):
        self.rule_id = rule_id
        self.title = title
        self.description = description
        self.severity = severity
        self.recommendation = recommendation

    def evaluate(self, host, port) -> bool:
        """Returns True if the rule conditions are met."""
        return False

    def get_evidence(self, host, port) -> str:
        """Returns evidence extracted from the scan results."""
        return ""

class OpenPortRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="RULE-NET-001",
            title="Open Port Discovered",
            description="An open network port was discovered on the target.",
            severity=FindingSeverity.INFORMATIONAL,
            recommendation="Review whether this service is required to be exposed. Close the port if unnecessary."
        )

    def evaluate(self, host, port) -> bool:
        return port.state.lower() == "open"

    def get_evidence(self, host, port) -> str:
        service_info = f" identified as {port.service.name}" if port.service and port.service.name else ""
        return f"{port.protocol.upper()} port {port.port} is open{service_info}."

class FtpExposedRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="RULE-NET-002",
            title="FTP Service Exposed",
            description="An FTP service was detected. FTP transmits data, including credentials, in plaintext.",
            severity=FindingSeverity.MEDIUM,
            recommendation="Prefer secure file transfer protocols such as SFTP or FTPS and restrict unnecessary exposure."
        )

    def evaluate(self, host, port) -> bool:
        if port.state.lower() == "open" and port.service and port.service.name:
            name = port.service.name.lower()
            return "ftp" in name and "sftp" not in name and "tftp" not in name
        return False

    def get_evidence(self, host, port) -> str:
        product_info = f" ({port.service.product})" if port.service.product else ""
        return f"FTP service{product_info} detected on {port.protocol.upper()} port {port.port}."

class TelnetExposedRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="RULE-NET-003",
            title="Telnet Service Exposed",
            description="A Telnet service was detected. Telnet is a legacy protocol that transmits all data in plaintext.",
            severity=FindingSeverity.MEDIUM,
            recommendation="Replace Telnet with SSH or another encrypted management protocol."
        )

    def evaluate(self, host, port) -> bool:
        if port.state.lower() == "open" and port.service and port.service.name:
            return "telnet" in port.service.name.lower()
        return False

    def get_evidence(self, host, port) -> str:
        return f"Telnet service detected on {port.protocol.upper()} port {port.port}."

class HttpExposedRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="RULE-NET-004",
            title="HTTP Service Detected",
            description="An unencrypted HTTP web service was detected.",
            severity=FindingSeverity.INFORMATIONAL,
            recommendation="Review whether HTTPS is required and ensure the web application is appropriately secured."
        )

    def evaluate(self, host, port) -> bool:
        if port.state.lower() == "open" and port.service and port.service.name:
            name = port.service.name.lower()
            return name == "http" or name.startswith("http-") or name == "www"
        return False

    def get_evidence(self, host, port) -> str:
        product_info = f" ({port.service.product})" if port.service.product else ""
        return f"HTTP service{product_info} detected on {port.protocol.upper()} port {port.port}."

# Registry of all active rules
ACTIVE_RULES = [
    OpenPortRule(),
    FtpExposedRule(),
    TelnetExposedRule(),
    HttpExposedRule()
]
