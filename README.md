# NetSecure: Network Security Assessment Dashboard

## Live Demo
🌐 **[Open NetSecure Interactive Live Demo](https://parthkotadiya36.github.io/NetSecure/)**
📁 **[View Repository Source Code](https://github.com/parthkotadiya36/NetSecure)**

> **Note**: The public live demo runs entirely in the browser using static, deterministic demonstration data. It does **not** execute network scans, call backend APIs, or access system services.

## 1. Overview
NetSecure is a professional, educational network security assessment dashboard designed for authorized network discovery and service enumeration within isolated cybersecurity labs. It provides a secure, structured interface for initiating Nmap scans, parsing results into actionable intelligence, and generating evidence-based security reports.

## 2. Problem Statement
Many cybersecurity students learn command-line tools like Nmap but struggle to integrate them into modern software architectures. Furthermore, existing open-source vulnerability scanners are often too complex, rely on unverified third-party exploits, or fail to enforce safe execution boundaries. NetSecure solves this by providing a transparent, educational application that strictly enforces safe scanning profiles and generates security findings based *only* on concrete evidence, ensuring truthfulness and reproducibility.

## 3. Features
- **Secure Scan Execution**: Safely invokes Nmap using strict subprocess parameterization (no `shell=True`) to prevent command injection.
- **Strict Target Validation**: Enforces IPv4 and strict hostname validation to prevent arbitrary network targeting.
- **Evidence-Based Risk Engine**: Evaluates discovered open ports against predefined rules to generate logical security findings (e.g., exposing plaintext FTP/Telnet) without inventing CVEs.
- **RESTful FastAPI Backend**: A modular backend providing asynchronous background scan execution and CRUD endpoints.
- **Vanilla JavaScript Frontend**: A lightweight, responsive, dependency-free SOC-style dashboard for interacting with the assessment data.
- **Assessment Reporting**: Generates printable HTML reports directly from the SQLite database.

## 4. Architecture
NetSecure employs a decoupled, asynchronous architecture.

```mermaid
flowchart TD
    A[Frontend Dashboard] -->|REST API Request| B[FastAPI Backend]
    B -->|Persists State| G[(SQLite Database)]
    B -->|Background Task| C[ScanService]
    C -->|Subprocess| D[NmapRunner]
    D -->|XML Output| E[XML Parser]
    E -->|Structured Data| F[Risk Engine]
    F -->|Findings & Evidence| G
    G -->|Query| H[Reporting Engine]
    H -->|HTML Report| A
```

## 5. Technology Stack
- **Backend Framework**: Python 3, FastAPI, Uvicorn
- **Database**: SQLite, SQLAlchemy ORM
- **Scanner**: Nmap
- **Testing**: Pytest, Starlette TestClient
- **Frontend**: HTML5, CSS3 (Custom Variables), Vanilla JavaScript

## 6. Project Structure
```text
NetSecure/
├── backend/
│   ├── app/
│   │   ├── api/routes/       # FastAPI endpoints
│   │   ├── analyzer/         # Evidence-based risk engine
│   │   ├── database/         # SQLAlchemy models and repositories
│   │   ├── reporting/        # HTML Report generation
│   │   ├── scanner/          # Nmap subprocess runner and XML parser
│   │   └── services/         # Orchestration layer
│   └── main.py               # Application entry point
├── frontend/
│   ├── css/style.css         # SOC-style responsive design
│   ├── js/                   # Vanilla Fetch API modules
│   └── *.html                # Dashboard pages
├── tests/                    # Pytest suite (Unit & Integration)
├── requirements.txt
└── README.md
```

## 7. Requirements
- Python 3.10+
- Nmap (installed and accessible in the system PATH)
- Linux/macOS (Recommended for local lab development)

## 8. Installation & Virtual Environment Setup
Clone the repository and set up a clean Python virtual environment to isolate dependencies:
```bash
git clone https://github.com/yourusername/NetSecure.git
cd NetSecure
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 9. Nmap Installation
Ensure Nmap is installed on the host system:
- **Ubuntu/Debian**: `sudo apt install nmap`
- **macOS**: `brew install nmap`
- **Windows**: Download the installer from the official Nmap site.

## 10. Running the Application

### Backend Setup
From the project root (with the virtual environment active):
```bash
uvicorn backend.app.main:app --reload
```
The FastAPI backend will start at `http://127.0.0.1:8000`.

### Frontend Setup
In a **new terminal window**, navigate to the frontend directory and start a simple local server:
```bash
cd frontend
python3 -m http.server 5173
```
Open your browser and navigate to `http://127.0.0.1:5173`.

## 11. API Documentation
FastAPI automatically generates interactive Swagger documentation. While the backend is running, visit:
- **Swagger UI**: `http://127.0.0.1:8000/docs`
- **ReDoc**: `http://127.0.0.1:8000/redoc`

## 12. Authorized-Lab Usage
**CRITICAL**: NetSecure is strictly for educational purposes within authorized, isolated lab environments (e.g., `127.0.0.1` or internal lab VMs). Do not use this tool against public infrastructure or networks where you lack explicit authorization. The frontend requires mandatory confirmation before any scan is permitted.

## 13. Scan Profiles
NetSecure restricts users to predefined Nmap profiles to ensure safety:
- **Quick**: Top 100 ports (`-T4 -F`)
- **Service Detection**: Versions and services (`-sV -T4`)
- **Full TCP**: All 65535 ports (`-p- -T4`)

## 14. Risk-Analysis Rules
The internal Risk Engine evaluates open ports against a strict set of rules. It will *never* invent vulnerabilities. Findings are generated based on concrete evidence, such as:
- **Insecure Protocols**: Detection of FTP (21) or Telnet (23) resulting in a MEDIUM severity finding due to plaintext data transmission.
- **Unencrypted Web Traffic**: Detection of HTTP (80) resulting in an INFORMATIONAL finding.

## 15. Reporting
When a scan is `COMPLETED`, users can view a professional HTML report directly from the Dashboard. The report synthesizes the target information, scan duration, discovered hosts/ports, and security findings. Users can utilize their browser's native **Print / Save as PDF** functionality to export the report for documentation.

## 16. Testing
NetSecure includes a comprehensive test suite (Unit and End-to-End Integration tests) built with Pytest.
```bash
# From the project root with the venv active
pytest -q tests/
```
*(Note: Automated tests utilize an isolated in-memory SQLite database and mocked Nmap subprocesses. They will not execute real network scans.)*

## 17. Security Considerations
- **Command Injection Prevention**: Nmap is executed using `subprocess.run` with a strict list of arguments. `shell=True` is explicitly avoided.
- **Path Traversal Protection**: Output files are generated using UUIDs and safely joined to restricted data directories.
- **XSS Prevention**: All database-derived strings (e.g., hostnames, service names, findings) are safely escaped using `html.escape()` before being injected into the HTML report template.
- **SQL Injection Prevention**: SQLAlchemy ORM handles parameterized queries natively.

## 18. Limitations
- **No Exploitation**: The application does not perform active vulnerability exploitation, credential brute-forcing, or CVE mapping.
- **Reporting Generator**: Report export relies on the browser's native PDF engine rather than a heavy backend dependency like `wkhtmltopdf`.

## 19. Future Improvements
- Implement WebSocket support for real-time frontend status updates (replacing the current polling architecture).
- Add support for authenticated Nmap scans or specific NSE scripts.
- Introduce user authentication and role-based access control.

## 20. Screenshots
*(Placeholder for final project documentation)*
- Dashboard Overview
- New Scan Initiation
- Scan Results & Findings
- Generated Security Report
- FastAPI Swagger Documentation

## 21. Verified Resume Claims
The following technical achievements are demonstrably supported by this repository's codebase:
- Developed a Python-based network security assessment dashboard.
- Integrated Nmap for authorized network and service discovery.
- Parsed Nmap XML output into structured data objects.
- Built a RESTful FastAPI backend utilizing background tasks.
- Implemented SQLite persistence using the SQLAlchemy ORM.
- Developed an evidence-driven risk analysis engine to map open services to security findings.
- Built a responsive, vanilla HTML/CSS/JavaScript dashboard via the Fetch API.
- Engineered automated HTML report generation.
- Validated application integrity through a comprehensive Pytest automated testing suite.

## 22. License
[MIT License](LICENSE)

## 23. Browser Testing
NetSecure uses Python **Playwright** for browser-level end-to-end (E2E) automated testing of the frontend interface and user workflows.

### Safety & Isolation
- **No External Scanning**: All Playwright tests strictly run against local endpoints (`http://127.0.0.1:5173` and `http://127.0.0.1:8000`) or intercept network calls (`page.route()`) using predefined fixtures (`tests/fixtures/sample_nmap.xml`).
- **No Public Targets**: Automated tests will never scan public websites or third-party infrastructure.

### Execution Commands
1. Activate virtual environment:
   ```bash
   source venv/bin/activate
   ```

2. Run Backend Unit & API Tests:
   ```bash
   pytest -q tests/
   ```

3. Run Playwright End-to-End Browser Tests:
   ```bash
   pytest -q tests/e2e/
   ```

*(Note: Playwright browser tests will capture failure screenshots to `test-artifacts/screenshots/` and fail if any unexpected JavaScript console errors occur during execution.)*

