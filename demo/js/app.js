/**
 * NetSecure Public Live Demo UI Controller
 * Operates purely in-memory using DEMO_DATA.
 * Zero network requests to backend servers.
 */

// Utility: HTML Escaper
function escapeHtml(unsafe) {
    if (!unsafe) return '';
    return String(unsafe)
         .replace(/&/g, "&amp;")
         .replace(/</g, "&lt;")
         .replace(/>/g, "&gt;")
         .replace(/"/g, "&quot;")
         .replace(/'/g, "&#039;");
}

function formatDate(dateString) {
    if (!dateString) return 'N/A';
    const date = new Date(dateString);
    return date.toLocaleString();
}

function getSeverityClass(severity) {
    if (!severity) return 'info';
    return severity.toLowerCase();
}

// Global Demo Context Initializer
document.addEventListener('DOMContentLoaded', () => {
    // 1. Initialize Header/Sidebar System Status Indicator
    const statusApiEl = document.getElementById('status-api');
    const headerStatusEl = document.getElementById('header-system-status');
    
    if (statusApiEl) {
        statusApiEl.innerHTML = '<span class="status-dot"></span> DEMO MODE';
    }
    if (headerStatusEl) {
        headerStatusEl.textContent = 'DEMO MODE ACTIVE';
    }

    // 2. Determine Current Page & Render Content
    const path = window.location.pathname;
    
    renderDemoLinks();
    if (document.getElementById('recent-scans-body')) {
        renderDemoDashboard();
    } else if (path.includes('scan.html')) {
        initDemoScanForm();
    } else if (path.includes('results.html')) {
        renderDemoResults();
    } else if (path.includes('history.html')) {
        renderDemoHistory();
    }
});

// Render Dashboard View
function renderDemoDashboard() {
    const demoData = window.NETSECURE_DEMO_DATA;
    const scans = demoData.scans;

    mountDrift(scans, demoComparison, true);
    const totalEl = document.getElementById('stat-total');
    const completedEl = document.getElementById('stat-completed');
    const findingsEl = document.getElementById('stat-findings');
    const recentTableBody = document.getElementById('recent-scans-body');

    if (totalEl) totalEl.textContent = scans.length;
    if (completedEl) completedEl.textContent = scans.filter(s => s.status === 'COMPLETED').length;
    
    let totalFindings = scans.reduce((acc, curr) => acc + (curr.findings_count || 0), 0);
    if (findingsEl) findingsEl.textContent = totalFindings;

    if (recentTableBody) {
        recentTableBody.innerHTML = '';
        scans.forEach(scan => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><code>${escapeHtml(scan.id)}</code></td>
                <td><strong>${escapeHtml(scan.target)}</strong></td>
                <td><span class="badge info">${escapeHtml(scan.scan_profile)}</span></td>
                <td><span class="badge completed">${escapeHtml(scan.status)}</span></td>
                <td>${formatDate(scan.completed_at)}</td>
                <td><a href="results.html?id=${escapeHtml(scan.id)}" class="btn btn-secondary" style="padding: 2px 8px; font-size: 11px;">View</a></td>
            `;
            recentTableBody.appendChild(tr);
        });
    }

}

function renderDemoLinks() {
    const scans = window.NETSECURE_DEMO_DATA.scans;
    // Keep sidebar links usable on every demo page.
    const recentTargetsList = document.getElementById('recent-targets-list');
    if (recentTargetsList) {
        recentTargetsList.innerHTML = '';
        const uniqueTargets = [...new Set(scans.map(s => s.target))];
        uniqueTargets.forEach(target => {
            const li = document.createElement('li');
            const a = document.createElement('a');
            a.href = 'results.html?id=' + encodeURIComponent(scans.find(r => r.target === target).id);
            a.className = 'target-link';
            a.textContent = target;
            li.append(a);
            recentTargetsList.appendChild(li);
        });
    }
}

// Initialize New Assessment Form View
function initDemoScanForm() {
    const form = document.getElementById('scan-form');
    const submitBtn = document.getElementById('submit-btn');

    if (submitBtn) {
        submitBtn.addEventListener('click', (e) => {
            e.preventDefault();
            // Direct redirect to pre-generated demo assessment results
            window.location.href = 'results.html?id=demo-scan-1001';
        });
    }
}

// Render Assessment Results View
function renderDemoResults() {
    const { scans, activeScan } = window.NETSECURE_DEMO_DATA;
    const id = new URLSearchParams(location.search).get('id') || activeScan.id;
    const selected = scans.find(row => row.id === id);
    // Only the first sample has a full report. Never substitute unrelated evidence.
    if (id !== activeScan.id) {
        document.getElementById('btn-report').hidden = true;
        const workspace = document.querySelector('.page-workspace');
        if (!selected) {
            workspace.textContent = 'This sample does not exist. Choose a report from History.';
            return;
        }
        for (const [key, value] of Object.entries({
            'summary-target': selected.target, 'summary-status': selected.status,
            'summary-profile': selected.scan_profile, 'summary-time': formatDate(selected.completed_at),
            'stat-hosts': selected.hosts_count, 'stat-ports': selected.ports_count,
            'stat-findings': selected.findings_count
        })) document.getElementById(key).textContent = value;
        document.getElementById('network-vis-container').closest('.workbench-card').remove();
        const note = document.getElementById('findings-list').closest('.workbench-card');
        note.textContent = 'This archive entry contains summary counts only. ';
        const full = document.createElement('a');
        full.textContent = 'Open the detailed example →';
        full.href = 'results.html?id=' + encodeURIComponent(activeScan.id);
        note.append(full);
        return;
    }

    // Set Summary Headers
    const targetEl = document.getElementById('summary-target');
    const statusEl = document.getElementById('summary-status');
    const profileEl = document.getElementById('summary-profile');
    const timeEl = document.getElementById('summary-time');
    
    if (targetEl) targetEl.textContent = activeScan.target;
    if (statusEl) statusEl.textContent = activeScan.status;
    if (profileEl) profileEl.textContent = activeScan.scan_profile;
    if (timeEl) timeEl.textContent = formatDate(activeScan.completed_at);

    // Set Quick Stats
    const statHosts = document.getElementById('stat-hosts');
    const statPorts = document.getElementById('stat-ports');
    const statFindings = document.getElementById('stat-findings');
    
    if (statHosts) statHosts.textContent = activeScan.hosts.length;
    
    let totalPorts = activeScan.hosts.reduce((acc, h) => acc + h.ports.length, 0);
    if (statPorts) statPorts.textContent = totalPorts;
    if (statFindings) statFindings.textContent = activeScan.findings.length;

    // Set Security Report link
    const btnReport = document.getElementById('btn-report');
    if (btnReport) {
        btnReport.href = `report.html?id=${activeScan.id}`;
    }

    // Render Host Visualization Tree
    const visContainer = document.getElementById('network-vis-container');
    if (visContainer) {
        let treeText = `[TARGET NETWORK] ${activeScan.target}\n`;
        activeScan.hosts.forEach((host, hIdx) => {
            const isLastHost = hIdx === activeScan.hosts.length - 1;
            const hPrefix = isLastHost ? "└── " : "├── ";
            treeText += `${hPrefix}[HOST] ${host.address} (${host.hostname || 'no-hostname'}) - Status: UP\n`;
            
            host.ports.forEach((port, pIdx) => {
                const isLastPort = pIdx === host.ports.length - 1;
                const pIndent = isLastHost ? "    " : "│   ";
                const pPrefix = isLastPort ? "└── " : "├── ";
                const prodStr = port.product ? ` [${port.product} ${port.version || ''}]` : '';
                treeText += `${pIndent}${pPrefix}TCP / ${port.port} : ${port.service.toUpperCase()}${prodStr}\n`;
            });
        });
        visContainer.textContent = treeText;
    }

    // Render Security Findings Cards
    const findingsList = document.getElementById('findings-list');
    if (findingsList) {
        findingsList.innerHTML = '';
        activeScan.findings.forEach(f => {
            const sevClass = getSeverityClass(f.severity);
            const card = document.createElement('div');
            card.className = `finding-block ${sevClass}`;
            card.innerHTML = `
                <div class="finding-title">
                    <span class="badge ${sevClass}">${escapeHtml(f.severity)}</span>
                    <span>${escapeHtml(f.title)}</span>
                </div>
                <p style="font-size: 12px; margin-bottom: 6px; color: var(--text-main);">${escapeHtml(f.description)}</p>
                <div class="evidence-box">${escapeHtml(f.evidence)}</div>
                <p style="font-size: 11px; color: var(--text-muted);"><strong>Recommendation:</strong> ${escapeHtml(f.recommendation)}</p>
            `;
            findingsList.appendChild(card);
        });
    }
}

// Render Assessment History View
function renderDemoHistory() {
    const scans = window.NETSECURE_DEMO_DATA.scans;
    const historyBody = document.getElementById('history-body');

    if (historyBody) {
        historyBody.innerHTML = '';
        scans.forEach(scan => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><code>${escapeHtml(scan.id)}</code></td>
                <td><strong>${escapeHtml(scan.target)}</strong></td>
                <td><span class="badge info">${escapeHtml(scan.scan_profile)}</span></td>
                <td><span class="badge completed">${escapeHtml(scan.status)}</span></td>
                <td>${formatDate(scan.completed_at)}</td>
                <td>
                    <a href="results.html?id=${escapeHtml(scan.id)}" class="btn btn-secondary" style="padding: 2px 8px; font-size: 11px;">View</a>
                </td>
            `;
            historyBody.appendChild(tr);
        });
    }
}
