import subprocess
import ipaddress
import re
import os
import uuid
from typing import Dict, List, Tuple

# Predefined profiles
SCAN_PROFILES: Dict[str, List[str]] = {
    "quick": ["-T4", "-F"],
    "service_detection": ["-sV", "-T4"],
    "full_tcp": ["-p-", "-T4"]
}

def validate_target(target: str) -> bool:
    """
    Validates if a target is an authorized IPv4 address or hostname.
    Does not allow arbitrary shell syntax or multiple targets.
    """
    if not target or type(target) is not str:
        return False
        
    # Check if it's a valid IPv4 address
    try:
        ipaddress.IPv4Address(target)
        return True
    except ipaddress.AddressValueError:
        pass
        
    # Strictly validate hostname (alphanumeric and hyphens/dots only)
    # This prevents shell injection like `example.com; rm -rf /`
    hostname_regex = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
    if hostname_regex.match(target):
        return True
        
    # Also allow simple local hostnames without dots, e.g., 'localhost'
    simple_host_regex = re.compile(r"^[a-zA-Z0-9-]{1,63}$")
    if simple_host_regex.match(target):
        return True
        
    return False

class NmapRunner:
    def __init__(self, data_dir: str = "data"):
        self.data_dir = data_dir
        if not os.path.exists(self.data_dir):
            os.makedirs(self.data_dir, exist_ok=True)

    def _check_nmap_installed(self) -> bool:
        try:
            # check if nmap is in PATH
            subprocess.run(["nmap", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    def run_scan(self, target: str, profile: str, timeout: int = 300) -> Tuple[bool, str, str]:
        """
        Executes Nmap safely using subprocess argument lists.
        Returns (success_bool, xml_file_path_or_empty, error_message).
        """
        if not self._check_nmap_installed():
            return False, "", "Nmap is not installed or not found in system PATH."

        if not validate_target(target):
            return False, "", "Invalid target format. Only IPv4 or strict hostnames allowed."

        if profile not in SCAN_PROFILES:
            return False, "", f"Invalid scan profile. Allowed: {list(SCAN_PROFILES.keys())}"

        # Generate a unique filename for the XML output
        xml_filename = f"scan_{uuid.uuid4().hex}.xml"
        xml_filepath = os.path.join(self.data_dir, xml_filename)

        # Build the command using a list (NO shell=True)
        # Base command + profile arguments + output format + target
        command = ["nmap"] + SCAN_PROFILES[profile] + ["-oX", xml_filepath, target]

        try:
            # Execute with a timeout
            process = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                text=True,
                check=False
            )

            if process.returncode != 0:
                # Nmap failed
                error_msg = process.stderr.strip() or "Nmap exited with non-zero status."
                if os.path.exists(xml_filepath):
                    os.remove(xml_filepath)
                return False, "", error_msg

            if not os.path.exists(xml_filepath):
                return False, "", "Nmap succeeded but XML output file was not created."

            return True, xml_filepath, ""

        except subprocess.TimeoutExpired:
            return False, "", f"Scan timed out after {timeout} seconds."
        except Exception as e:
            return False, "", f"Unexpected error during scan execution: {str(e)}"
