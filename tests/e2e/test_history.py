import json
import pytest
from playwright.sync_api import Page, expect


def test_history_table_display(page: Page, frontend_url: str, backend_url: str, mock_scan_data):
    """Test 9 — Verify History page table display with controlled scan records."""
    scans_list = [
        mock_scan_data,
        {
            "id": "scan-lab-09876",
            "target": "10.0.0.5",
            "scan_profile": "quick",
            "status": "COMPLETED",
            "started_at": "2023-07-24T11:00:00Z",
            "completed_at": "2023-07-24T11:00:05Z",
            "error_message": None,
            "hosts": []
        }
    ]

    page.route(f"{backend_url}/scans/", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(scans_list)
    ))

    page.goto(f"{frontend_url}/history.html")
    page.wait_for_selector("#history-body tr")

    rows = page.locator("#history-body tr")
    expect(rows).to_have_count(2)

    # Row 1
    row_1 = rows.nth(0)
    expect(row_1).to_contain_text("test-e2e")
    expect(row_1).to_contain_text("192.168.1.100")
    expect(row_1.locator(".badge")).to_have_text("COMPLETED")
    expect(row_1.locator("a.btn-primary")).to_be_visible()

    # Row 2
    row_2 = rows.nth(1)
    expect(row_2).to_contain_text("scan-lab")
    expect(row_2).to_contain_text("10.0.0.5")


def test_history_delete_modal_workflow(page: Page, frontend_url: str, backend_url: str, mock_scan_data):
    """Test 9 — Verify deleting a scan record via the confirmation modal."""
    scans = [dict(mock_scan_data)]
    scan_id = mock_scan_data["id"]

    def handle_get_scans(route):
        route.fulfill(status=200, content_type="application/json", body=json.dumps(scans))

    def handle_delete_scan(route):
        nonlocal scans
        scans = [s for s in scans if s["id"] != scan_id]
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"detail": "Scan deleted successfully"}))

    page.route(f"{backend_url}/scans/", handle_get_scans)
    page.route(f"{backend_url}/scans/{scan_id}", handle_delete_scan)

    page.goto(f"{frontend_url}/history.html")
    page.wait_for_selector("#history-body tr")

    # Click Delete button specifically on the target row
    target_row = page.locator("#history-body tr", has_text="192.168.1.100")
    delete_btn = target_row.locator("button", has_text="Delete")
    delete_btn.click()

    # Modal should open
    modal_overlay = page.locator("#modal-overlay")
    expect(modal_overlay).not_to_have_class("modal-overlay hidden")
    expect(page.locator(".modal-title")).to_have_text("Delete Record")

    # Click Confirm Delete
    confirm_btn = page.locator("#btn-confirm-delete")
    confirm_btn.click()

    # Modal closes and empty state appears
    page.wait_for_selector("#empty-state:not(.hidden)")
    expect(page.locator("#empty-state")).to_contain_text("No historical records found.")
