import pytest
from playwright.sync_api import Page, expect


def test_website_load_and_branding(page: Page, frontend_url: str):
    """Test 1 — Verify website initial loading, branding, header, and console hygiene."""
    page.goto(f"{frontend_url}/index.html")

    # Verify Page Title
    assert "NetSecure" in page.title()

    # Verify NetSecure Branding in top bar
    brand = page.locator(".brand")
    expect(brand).to_be_visible()
    expect(brand).to_contain_text("NETSECURE")
    expect(brand).to_contain_text("Network Security Assessment")

    # Verify Main Navigation Rail
    nav = page.locator(".nav-rail")
    expect(nav).to_be_visible()
    expect(page.locator("a.nav-item", has_text="Overview")).to_be_visible()
    expect(page.locator("a.nav-item", has_text="New Assessment")).to_be_visible()
    expect(page.locator("a.nav-item", has_text="History")).to_be_visible()

    # Verify no uncaught JavaScript console errors
    assert len(page.console_errors) == 0, f"Console errors detected: {page.console_errors}"


def test_navigation_and_active_states(page: Page, frontend_url: str):
    """Test 2 — Verify navigation between Overview, New Assessment, and History pages."""
    page.goto(f"{frontend_url}/index.html")

    # 1. Overview Page
    overview_nav = page.locator("a.nav-item", has_text="Overview")
    expect(overview_nav).to_have_class("nav-item active")
    expect(page.locator(".page-title")).to_have_text("Overview")

    # 2. Navigate to New Assessment
    scan_nav = page.locator("a.nav-item", has_text="New Assessment")
    scan_nav.click()
    page.wait_for_url("**/scan.html")
    expect(page.locator("a.nav-item", has_text="New Assessment")).to_have_class("nav-item active")
    expect(page.locator(".page-title")).to_have_text("New Assessment")

    # 3. Navigate to History
    history_nav = page.locator("a.nav-item", has_text="History")
    history_nav.click()
    page.wait_for_url("**/history.html")
    expect(page.locator("a.nav-item", has_text="History")).to_have_class("nav-item active")
    expect(page.locator(".page-title")).to_have_text("Assessment History")

    # Verify no console errors occurred during navigation
    assert len(page.console_errors) == 0, f"Console errors detected during navigation: {page.console_errors}"


def test_responsive_layout(context, frontend_url: str):
    """Test 22 — Responsive layout check on Desktop (1440x900) vs Mobile (390x844)."""
    # 1. Desktop Viewport
    desktop_page = context.new_page()
    desktop_page.set_viewport_size({"width": 1440, "height": 900})
    desktop_page.goto(f"{frontend_url}/scan.html")
    
    # Target field and form controls must be visible and readable
    expect(desktop_page.locator("#target")).to_be_visible()
    expect(desktop_page.locator("#submit-btn")).to_be_visible()

    # 2. Mobile Viewport
    mobile_page = context.new_page()
    mobile_page.set_viewport_size({"width": 390, "height": 844})
    mobile_page.goto(f"{frontend_url}/scan.html")

    # Target field and submit button remain usable on mobile
    expect(mobile_page.locator("#target")).to_be_visible()
    expect(mobile_page.locator("#submit-btn")).to_be_visible()
    
    # Ensure button text is accessible
    expect(mobile_page.locator("#submit-btn")).to_contain_text("Start Assessment")


@pytest.mark.parametrize("width", [375, 1440])
def test_saved_report_drift(page, frontend_url, backend_url, mock_scan_data, width):
    page.set_viewport_size({"width": width, "height": 900})
    page.route(backend_url + "/scans/", lambda route: route.fulfill(json=[mock_scan_data]))
    page.route(backend_url + "/scans/" + mock_scan_data["id"] + "/drift",
               lambda route: route.fulfill(json={
                   "status": "unusual", "baseline_size": 9, "minimum_history": 9,
                   "tail_fraction": 0.1,
                   "metrics": [{"name": "Findings", "current": 3, "median": 1, "delta": 2}],
               }))
    page.goto(frontend_url + "/")
    expect(page.locator("#drift-status")).to_have_text("Unusual change")
    expect(page.locator("#drift-bars")).to_contain_text("Median 1 · +2")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not page.console_errors
