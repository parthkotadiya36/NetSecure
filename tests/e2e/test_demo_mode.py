import json
import pytest
from playwright.sync_api import Page, expect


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


@pytest.mark.parametrize("width", [375, 1440])
def test_drift_demo_navigation_and_export(page, ensure_demo_server, width):
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(ensure_demo_server + "/")
    expect(page.locator("#drift-status")).to_have_text("Unusual change")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    selector = page.locator("#drift-report")
    selector.select_option("demo-scan-0999")
    expect(page.locator("#drift-status")).to_have_text("Building a baseline")
    selector.select_option("demo-scan-1000")
    expect(page.locator("#drift-status")).to_have_text("Within the usual range")
    with page.expect_download() as captured:
        page.click("#drift-save")
    document = json.loads(captured.value.path().read_text())
    assert document["status"] == "typical"
    assert "192.168" not in str(document)
    page.click("#drift-link")
    expect(page.locator("#summary-target")).to_have_text("192.168.56.1")
    expect(page.locator("#btn-report")).to_be_hidden()
    assert not page.console_errors
