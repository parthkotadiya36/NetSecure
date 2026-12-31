from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from playwright.sync_api import sync_playwright, Page

BASE_DIR = Path(__file__).resolve().parents[2]
SCREENSHOT_DIR = BASE_DIR / "test-artifacts" / "screenshots"
BACKEND_URL = "http://127.0.0.1:8000/api"


@contextmanager
def static_site(folder):
    """Bind an ephemeral loopback port. Never use a running app or a real database."""
    handler = partial(SimpleHTTPRequestHandler, directory=str(BASE_DIR / folder))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


@pytest.fixture(scope="session")
def frontend_url():
    with static_site("frontend") as url:
        yield url


@pytest.fixture(scope="session")
def ensure_demo_server():
    with static_site("demo") as url:
        yield url


@pytest.fixture(scope="session")
def backend_url():
    return BACKEND_URL


@pytest.fixture(scope="session")
def browser_instance():
    """Session-scoped Playwright browser instance."""
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        yield browser
        browser.close()


@pytest.fixture
def context(browser_instance, frontend_url, ensure_demo_server):
    """Function-scoped browser context."""
    context = browser_instance.new_context(
        viewport={"width": 1440, "height": 900}
    )
    # Individual page.route mocks take priority over these safe defaults.
    def local_only(route):
        url = route.request.url
        if url.startswith((frontend_url + "/", ensure_demo_server + "/")):
            route.continue_()
        elif url == BACKEND_URL + "/health":
            route.fulfill(json={"status": "ok"})
        elif url == BACKEND_URL + "/scans/" and route.request.method == "GET":
            route.fulfill(json=[])
        else:
            route.abort()

    context.route("**/*", local_only)
    yield context
    context.close()


@pytest.fixture
def page(context, request):
    """Function-scoped browser page with console error tracking and auto screenshot on failure."""
    page: Page = context.new_page()
    
    # Console error tracking
    console_errors = []
    
    def on_console(msg):
        if msg.type == "error":
            text = msg.text
            location_url = (msg.location or {}).get("url", "")
            if "favicon" in text.lower() or "favicon" in location_url.lower():
                return
            if "fonts.googleapis.com" in text or "fonts.gstatic.com" in text or "ERR_INTERNET_DISCONNECTED" in text:
                return
            console_errors.append(text)
                
    def on_page_error(error):
        console_errors.append(str(error))

    page.on("console", on_console)
    page.on("pageerror", on_page_error)
    
    # Store errors list on page object for tests to inspect
    page.console_errors = console_errors

    yield page

    # Screenshot on test failure
    if hasattr(request.node, "rep_call") and request.node.rep_call.failed:
        SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
        sanitized_name = "".join([c if c.isalnum() else "_" for c in request.node.name])
        screenshot_path = SCREENSHOT_DIR / f"{sanitized_name}.png"
        try:
            page.screenshot(path=str(screenshot_path), full_page=True)
        except Exception as e:
            print(f"Failed to capture screenshot: {e}")


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Pytest hook to attach test call outcome to test node."""
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)


@pytest.fixture
def mock_scan_data():
    """Return deterministic test scan objects derived from sample_nmap.xml."""
    return {
        "id": "test-e2e-scan-12345",
        "target": "192.168.1.100",
        "scan_profile": "service_detection",
        "status": "COMPLETED",
        "started_at": "2023-07-24T10:00:00Z",
        "completed_at": "2023-07-24T10:00:12Z",
        "error_message": None,
        "hosts": [
            {
                "address": "192.168.1.100",
                "hostname": "lab-server.local",
                "status": "up",
                "ports": [
                    {
                        "port": 22,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "ssh",
                        "product": "OpenSSH",
                        "version": "8.2p1 Ubuntu 4ubuntu0.5",
                        "extrainfo": "Ubuntu Linux; protocol 2.0"
                    },
                    {
                        "port": 80,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "http",
                        "product": "nginx",
                        "version": None,
                        "extrainfo": None
                    },
                    {
                        "port": 3306,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "mysql",
                        "product": None,
                        "version": None,
                        "extrainfo": None
                    }
                ]
            }
        ]
    }


@pytest.fixture
def mock_findings_data():
    """Return deterministic security findings for test target."""
    return [
        {
            "id": 1,
            "title": "SSH SERVICE EXPOSED",
            "severity": "LOW",
            "description": "OpenSSH service detected on TCP port 22.",
            "evidence": "TCP / 22 open (ssh - OpenSSH 8.2p1)",
            "recommendation": "Use strong SSH key authentication and restrict access."
        },
        {
            "id": 2,
            "title": "UNENCRYPTED HTTP SERVICE",
            "severity": "MEDIUM",
            "description": "HTTP web service detected without mandatory TLS/HTTPS.",
            "evidence": "TCP / 80 open (http - nginx)",
            "recommendation": "Configure HTTPS with valid TLS certificates."
        }
    ]
