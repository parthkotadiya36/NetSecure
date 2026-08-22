import json
import pytest
from playwright.sync_api import Page, expect


def test_new_assessment_form_controls(page: Page, frontend_url: str):
    """Test 3 — Verify New Assessment form controls and initial disabled state."""
    page.goto(f"{frontend_url}/scan.html")

    target_input = page.locator("#target")
    expect(target_input).to_be_visible()

    # Target shortcuts
    this_comp_btn = page.locator("#btn-this-computer")
    lab_btn = page.locator("#btn-lab-target")
    expect(this_comp_btn).to_be_visible()
    expect(lab_btn).to_be_visible()

    # Scan profile options
    quick_profile = page.locator('.profile-block[data-profile="quick"]')
    service_profile = page.locator('.profile-block[data-profile="service_detection"]')
    full_profile = page.locator('.profile-block[data-profile="full_tcp"]')
    expect(quick_profile).to_be_visible()
    expect(service_profile).to_be_visible()
    expect(full_profile).to_be_visible()

    # Authorization Checkbox & Submit Button
    auth_checkbox = page.locator("#authorize")
    submit_btn = page.locator("#submit-btn")
    
    expect(auth_checkbox).to_be_visible()
    expect(auth_checkbox).not_to_be_checked()
    expect(submit_btn).to_be_disabled()

    # Checking authorization enables button
    auth_checkbox.check()
    expect(submit_btn).to_be_enabled()

    # Unchecking disables button again
    auth_checkbox.uncheck()
    expect(submit_btn).to_be_disabled()


def test_local_target_shortcuts(page: Page, frontend_url: str):
    """Test 4 — Verify local target shortcuts (127.0.0.1 and Lab target)."""
    page.goto(f"{frontend_url}/scan.html")

    target_input = page.locator("#target")
    this_comp_btn = page.locator("#btn-this-computer")

    # Click "This Computer" shortcut
    this_comp_btn.click()
    expect(target_input).to_have_value("127.0.0.1")
    assert target_input.get_attribute("readonly") is not None

    # Click "Lab Target" shortcut
    lab_btn = page.locator("#btn-lab-target")
    lab_btn.click()
    expect(target_input).to_have_value("")
    assert target_input.get_attribute("readonly") is None


def test_invalid_input_validation(page: Page, frontend_url: str, backend_url: str):
    """Test 10 — Verify invalid target validation through the browser UI."""
    page.goto(f"{frontend_url}/scan.html")

    target_input = page.locator("#target")
    auth_checkbox = page.locator("#authorize")
    submit_btn = page.locator("#submit-btn")

    # Fill invalid target
    target_input.fill("not a valid target !!!")
    auth_checkbox.check()

    # Mock API error response for invalid target format from backend
    def handle_invalid_scan(route):
        route.fulfill(
            status=400,
            content_type="application/json",
            body=json.dumps({"detail": "Invalid target format. Only IPv4 or strict hostnames allowed."})
        )

    page.route(f"{backend_url}/scans/", handle_invalid_scan)

    submit_btn.click()

    # Verify error message displayed in UI
    error_msg = page.locator("#form-error")
    expect(error_msg).to_be_visible()
    expect(error_msg).to_contain_text("Invalid target format")


def test_controlled_scan_workflow(page: Page, frontend_url: str, backend_url: str, mock_scan_data):
    """Test 5 — Verify end-to-end controlled scan workflow from trigger to status to results."""
    page.goto(f"{frontend_url}/scan.html")

    scan_id = mock_scan_data["id"]
    target_input = page.locator("#target")
    auth_checkbox = page.locator("#authorize")
    submit_btn = page.locator("#submit-btn")

    # Select Service Detection profile
    service_profile = page.locator('.profile-block[data-profile="service_detection"]')
    service_profile.click()

    target_input.fill("192.168.1.100")
    auth_checkbox.check()

    # Mock POST /api/scans/ response
    def handle_create_scan(route):
        route.fulfill(
            status=202,
            content_type="application/json",
            body=json.dumps({
                "id": scan_id,
                "target": "192.168.1.100",
                "scan_profile": "service_detection",
                "status": "PENDING",
                "started_at": "2023-07-24T10:00:00Z",
                "completed_at": None,
                "error_message": None,
                "hosts": []
            })
        )

    # Mock GET /api/scans/{scan_id} response transitioning to COMPLETED
    poll_count = 0
    def handle_get_scan(route):
        nonlocal poll_count
        poll_count += 1
        current_status = "RUNNING" if poll_count == 1 else "COMPLETED"
        scan_copy = dict(mock_scan_data)
        scan_copy["status"] = current_status
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(scan_copy)
        )

    page.route(f"{backend_url}/scans/", handle_create_scan)
    page.route(f"{backend_url}/scans/{scan_id}", handle_get_scan)

    submit_btn.click()

    # Verify transition to Assessment Running screen
    status_card = page.locator("#status-container")
    expect(status_card).to_be_visible()
    expect(page.locator("#status-target")).to_contain_text("192.168.1.100")

    # Verify auto-redirect to results page on completion
    page.wait_for_url(f"**/results.html?id={scan_id}", timeout=10000)
    assert f"id={scan_id}" in page.url
