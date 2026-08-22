import pytest
from unittest.mock import patch, MagicMock
import subprocess
from backend.app.scanner.nmap_runner import NmapRunner, validate_target

def test_validate_target():
    assert validate_target("192.168.1.1") is True
    assert validate_target("10.0.0.50") is True
    assert validate_target("localhost") is True
    assert validate_target("lab-server.local") is True
    
    # Invalid targets
    assert validate_target("127.0.0.1; rm -rf /") is False
    assert validate_target("https://google.com") is False
    assert validate_target("999.999.999.999") is False
    assert validate_target("-iL targets.txt") is False
    assert validate_target("") is False
    assert validate_target(None) is False

@patch("backend.app.scanner.nmap_runner.subprocess.run")
def test_check_nmap_installed(mock_run):
    # Mock successful execution
    mock_run.return_value = MagicMock(returncode=0)
    runner = NmapRunner(data_dir="tests/fixtures")
    assert runner._check_nmap_installed() is True

@patch("backend.app.scanner.nmap_runner.subprocess.run")
def test_check_nmap_not_installed(mock_run):
    mock_run.side_effect = FileNotFoundError()
    runner = NmapRunner(data_dir="tests/fixtures")
    assert runner._check_nmap_installed() is False

@patch("backend.app.scanner.nmap_runner.NmapRunner._check_nmap_installed", return_value=True)
@patch("backend.app.scanner.nmap_runner.subprocess.run")
@patch("backend.app.scanner.nmap_runner.os.path.exists", return_value=True)
def test_run_scan_success(mock_exists, mock_run, mock_installed):
    mock_process = MagicMock()
    mock_process.returncode = 0
    mock_run.return_value = mock_process

    runner = NmapRunner(data_dir="tests/fixtures")
    success, xml_path, error_msg = runner.run_scan("192.168.1.1", "quick")
    
    assert success is True
    assert xml_path.endswith(".xml")
    assert error_msg == ""

    # Check that subprocess.run was called with correct arguments
    called_args = mock_run.call_args[0][0]
    assert called_args[0] == "nmap"
    assert "-T4" in called_args
    assert "-F" in called_args
    assert "192.168.1.1" in called_args
    assert "-oX" in called_args

@patch("backend.app.scanner.nmap_runner.NmapRunner._check_nmap_installed", return_value=True)
def test_run_scan_invalid_target(mock_installed):
    runner = NmapRunner(data_dir="tests/fixtures")
    success, xml_path, error_msg = runner.run_scan("invalid_target_#$%", "quick")
    
    assert success is False
    assert "Invalid target" in error_msg

@patch("backend.app.scanner.nmap_runner.NmapRunner._check_nmap_installed", return_value=True)
def test_run_scan_invalid_profile(mock_installed):
    runner = NmapRunner(data_dir="tests/fixtures")
    success, xml_path, error_msg = runner.run_scan("192.168.1.1", "hacker_profile")
    
    assert success is False
    assert "Invalid scan profile" in error_msg

@patch("backend.app.scanner.nmap_runner.NmapRunner._check_nmap_installed", return_value=True)
@patch("backend.app.scanner.nmap_runner.subprocess.run")
def test_run_scan_timeout(mock_run, mock_installed):
    mock_run.side_effect = subprocess.TimeoutExpired(cmd=["nmap"], timeout=300)
    
    runner = NmapRunner(data_dir="tests/fixtures")
    success, xml_path, error_msg = runner.run_scan("192.168.1.1", "quick")
    
    assert success is False
    assert "timed out" in error_msg

@patch("backend.app.scanner.nmap_runner.NmapRunner._check_nmap_installed", return_value=True)
@patch("backend.app.scanner.nmap_runner.subprocess.run")
def test_run_scan_non_zero_exit(mock_run, mock_installed):
    mock_process = MagicMock()
    mock_process.returncode = 1
    mock_process.stderr = "Nmap failed to resolve target"
    mock_run.return_value = mock_process
    
    runner = NmapRunner(data_dir="tests/fixtures")
    success, xml_path, error_msg = runner.run_scan("192.168.1.1", "quick")
    
    assert success is False
    assert "Nmap failed to resolve target" in error_msg
