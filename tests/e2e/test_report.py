import json
import pytest
from playwright.sync_api import Page, expect


def test_security_report_navigation_and_content(page: Page, frontend_url: str, backend_url: str, mock_scan_data, mock_findings_data):
    """Test 8 — Verify navigating to and viewing the generated HTML security report."""
    scan_id = mock_scan_data["id"]

    page.route(f"{backend_url}/scans/{scan_id}", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(mock_scan_data)
    ))
    page.route(f"{backend_url}/scans/{scan_id}/findings", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(mock_findings_data)
    ))

    page.goto(f"{frontend_url}/results.html?id={scan_id}")
    page.wait_for_selector("#btn-report:not(.hidden)")

    report_btn = page.locator("#btn-report")
    expect(report_btn).to_be_visible()
    expect(report_btn).to_have_attribute("href", f"{backend_url}/scans/{scan_id}/report")

    # Mock HTML Report endpoint response
    html_report_body = f"""
    <!DOCTYPE html>
    <html>
    <head><title>NetSecure Report - {scan_id}</title></head>
    <body>
        <h1>NetSecure Security Assessment Report</h1>
        <div>Target: 192.168.1.100</div>
        <div>Profile: SERVICE DETECTION</div>
        <div>Status: COMPLETED</div>
        <div>Discovered Host: lab-server.local</div>
        <div>Port: 22 (SSH)</div>
        <div>Port: 80 (HTTP)</div>
        <div>Finding: SSH SERVICE EXPOSED</div>
        <div>Evidence: TCP / 22 open</div>
        <div>Recommendation: Use key authentication</div>
    </body>
    </html>
    """

    page.route(f"{backend_url}/scans/{scan_id}/report", lambda route: route.fulfill(
        status=200, content_type="text/html", body=html_report_body
    ))

    # Navigate to report URL
    page.goto(f"{backend_url}/scans/{scan_id}/report")

    assert "NetSecure Report" in page.title()
    expect(page.locator("h1")).to_contain_text("NetSecure Security Assessment Report")
    expect(page.locator("body")).to_contain_text("Target: 192.168.1.100")
    expect(page.locator("body")).to_contain_text("Finding: SSH SERVICE EXPOSED")
    expect(page.locator("body")).to_contain_text("Evidence: TCP / 22 open")


def test_api_error_handling_ui(page: Page, frontend_url: str, backend_url: str):
    """Test 12 — Verify UI error handling when API backend returns failures or is unreachable."""
    # 1. Non-existent Scan ID (HTTP 404)
    page.route(f"{backend_url}/scans/missing-id-999", lambda route: route.fulfill(
        status=404, content_type="application/json", body=json.dumps({"detail": "Scan missing-id-999 not found."})
    ))
    page.route(f"{backend_url}/scans/missing-id-999/findings", lambda route: route.fulfill(
        status=404, content_type="application/json", body=json.dumps({"detail": "Scan not found."})
    ))

    page.goto(f"{frontend_url}/results.html?id=missing-id-999")

    # Error message container should be visible with friendly text
    error_container = page.locator("#error-container")
    expect(error_container).to_be_visible()
    expect(error_container).to_contain_text("missing-id-999")

    # Results content should remain hidden, avoiding white screen or layout crash
    expect(page.locator("#results-content")).to_have_class("hidden")

    # 2. Server Unavailable / Connectivity Error
    page.route(f"{backend_url}/health", lambda route: route.abort("failed"))

    page.goto(f"{frontend_url}/index.html")
    
    # System status in header should reflect SYSTEM OFFLINE gracefully
    header_status = page.locator("#header-system-status")
    expect(header_status).to_contain_text("SYSTEM OFFLINE")
