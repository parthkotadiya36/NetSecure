import pytest
import subprocess
import time
import socket
from playwright.sync_api import Page, expect

@pytest.fixture(scope="module", autouse=True)
def ensure_demo_server():
    """Starts a local HTTP server for the demo/ directory on port 5174."""
    soc = socket.socket()
    port = 5174
    is_open = soc.connect_ex(('127.0.0.1', port)) == 0
    soc.close()
    
    proc = None
    if not is_open:
        proc = subprocess.Popen(['python3', '-m', 'http.server', str(port), '-d', 'demo'])
        time.sleep(1)
        
    yield f"http://127.0.0.1:{port}"
    
    if proc:
        proc.terminate()
        proc.wait()

def test_demo_dashboard_and_isolation(page: Page, ensure_demo_server):
    demo_base_url = ensure_demo_server
    requested_urls = []

    # Monitor all network requests to verify NO calls are made to localhost:8000 or /api/
    page.on("request", lambda req: requested_urls.append(req.url))

    page.goto(f"{demo_base_url}/index.html")

    # Verify DEMO MODE header and banner
    expect(page.locator(".demo-disclaimer-banner")).to_contain_text("DEMO MODE")
    expect(page.locator(".demo-disclaimer-banner")).to_contain_text("Demonstration data only")
    expect(page.locator("#status-api")).to_contain_text("DEMO MODE")

    # Verify dashboard statistics
    expect(page.locator("#stat-total")).to_have_text("3")
    expect(page.locator("#stat-completed")).to_have_text("3")

    # Confirm ZERO requests to backend (8000 / /api/)
    backend_calls = [url for url in requested_urls if "8000" in url or "/api/" in url]
    assert len(backend_calls) == 0, f"Backend calls detected in demo mode: {backend_calls}"

def test_demo_new_assessment_page(page: Page, ensure_demo_server):
    demo_base_url = ensure_demo_server

    page.goto(f"{demo_base_url}/scan.html")

    # Verify notice and disabled controls
    expect(page.locator("#target")).to_have_value("demo.internal")
    expect(page.locator("#target")).to_have_attribute("readonly", "")
    expect(page.locator("#submit-btn")).to_contain_text("View Demo Assessment")

    # Click CTA button and verify redirection to results.html
    page.click("#submit-btn")
    page.wait_for_url(f"{demo_base_url}/results.html?id=demo-scan-1001")
    expect(page.locator("#summary-target")).to_have_text("demo.internal")

def test_demo_results_page_and_tree(page: Page, ensure_demo_server):
    demo_base_url = ensure_demo_server

    page.goto(f"{demo_base_url}/results.html?id=demo-scan-1001")

    expect(page.locator("#summary-target")).to_have_text("demo.internal")
    expect(page.locator("#summary-status")).to_have_text("COMPLETED")
    expect(page.locator("#stat-hosts")).to_have_text("1")
    expect(page.locator("#stat-ports")).to_have_text("3")
    expect(page.locator("#stat-findings")).to_have_text("3")

    # Host Tree Check
    vis = page.locator("#network-vis-container")
    expect(vis).to_contain_text("192.168.56.10")
    expect(vis).to_contain_text("TCP / 21 : FTP")
    expect(vis).to_contain_text("TCP / 22 : SSH")
    expect(vis).to_contain_text("TCP / 80 : HTTP")

    # Findings Check
    expect(page.locator("#findings-list")).to_contain_text("Insecure Plaintext Authentication Protocol (FTP)")

def test_demo_report_page(page: Page, ensure_demo_server):
    demo_base_url = ensure_demo_server

    page.goto(f"{demo_base_url}/results.html?id=demo-scan-1001")
    page.click("#btn-report")

    page.wait_for_url(f"{demo_base_url}/report.html?id=demo-scan-1001")
    expect(page.locator("h1")).to_contain_text("NetSecure Assessment Report")
    expect(page.locator(".disclaimer")).to_contain_text("DEMO MODE DISCLAIMER")

def test_demo_history_page(page: Page, ensure_demo_server):
    demo_base_url = ensure_demo_server

    page.goto(f"{demo_base_url}/history.html")

    expect(page.locator("#history-body tr")).to_have_count(3)
    expect(page.locator("#history-body tr").first).to_contain_text("demo.internal")
