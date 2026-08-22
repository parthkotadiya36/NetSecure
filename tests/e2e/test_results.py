import json
import pytest
from playwright.sync_api import Page, expect


def test_results_page_and_host_tree(page: Page, frontend_url: str, backend_url: str, mock_scan_data, mock_findings_data):
    """Test 6 — Verify Results page metadata, summary cards, and ASCII host tree visualization."""
    scan_id = mock_scan_data["id"]

    # Mock API routes for GET /api/scans/{scan_id} and GET /api/scans/{scan_id}/findings
    page.route(f"{backend_url}/scans/{scan_id}", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(mock_scan_data)
    ))
    page.route(f"{backend_url}/scans/{scan_id}/findings", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(mock_findings_data)
    ))

    page.goto(f"{frontend_url}/results.html?id={scan_id}")

    # Wait for results content to load
    page.wait_for_selector("#results-content:not(.hidden)")

    # 1. Summary Header & Stats
    expect(page.locator("#summary-id")).to_contain_text(scan_id)
    expect(page.locator("#summary-target")).to_have_text("192.168.1.100")
    expect(page.locator("#summary-status")).to_have_text("COMPLETED")
    expect(page.locator("#summary-profile")).to_contain_text("service detection", ignore_case=True)

    expect(page.locator("#stat-hosts")).to_have_text("1")
    expect(page.locator("#stat-ports")).to_have_text("3")
    expect(page.locator("#stat-findings")).to_have_text("2")

    # 2. Network Discovery (ASCII Host Tree)
    vis_container = page.locator("#network-vis-container")
    expect(vis_container).to_be_visible()

    # Host heading
    expect(vis_container).to_contain_text("HOST 192.168.1.100 (lab-server.local)")

    # Ports & Services
    expect(vis_container).to_contain_text("TCP / 22")
    expect(vis_container).to_contain_text("[OPEN]")
    expect(vis_container).to_contain_text("SSH")
    expect(vis_container).to_contain_text("OpenSSH 8.2p1 Ubuntu 4ubuntu0.5")

    expect(vis_container).to_contain_text("TCP / 80")
    expect(vis_container).to_contain_text("nginx", ignore_case=True)

    expect(vis_container).to_contain_text("TCP / 3306")
    expect(vis_container).to_contain_text("MYSQL")


def test_security_findings_display(page: Page, frontend_url: str, backend_url: str, mock_scan_data, mock_findings_data):
    """Test 7 — Verify security findings rendering (severity, title, description, evidence, recommendation)."""
    scan_id = mock_scan_data["id"]

    page.route(f"{backend_url}/scans/{scan_id}", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(mock_scan_data)
    ))
    page.route(f"{backend_url}/scans/{scan_id}/findings", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(mock_findings_data)
    ))

    page.goto(f"{frontend_url}/results.html?id={scan_id}")
    page.wait_for_selector("#findings-container .finding-block")

    findings = page.locator("#findings-container .finding-block")
    expect(findings).to_have_count(2)

    # 1. First Finding (SSH Service Exposed)
    finding_1 = findings.nth(0)
    expect(finding_1.locator(".finding-title")).to_have_text("SSH SERVICE EXPOSED")
    expect(finding_1.locator(".badge")).to_have_text("LOW")
    expect(finding_1.locator(".finding-desc")).to_contain_text("OpenSSH service detected on TCP port 22.")
    expect(finding_1.locator(".finding-evidence")).to_contain_text("TCP / 22 open (ssh - OpenSSH 8.2p1)")

    # 2. Second Finding (Unencrypted HTTP Service)
    finding_2 = findings.nth(1)
    expect(finding_2.locator(".finding-title")).to_have_text("UNENCRYPTED HTTP SERVICE")
    expect(finding_2.locator(".badge")).to_have_text("MEDIUM")
    expect(finding_2.locator(".finding-desc")).to_contain_text("HTTP web service detected without mandatory TLS/HTTPS.")
    expect(finding_2.locator(".finding-evidence")).to_contain_text("TCP / 80 open (http - nginx)")
