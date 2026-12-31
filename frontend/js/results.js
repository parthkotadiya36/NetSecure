document.addEventListener('DOMContentLoaded', async () => {
    const urlParams = new URLSearchParams(window.location.search);
    const scanId = urlParams.get('id');
    
    if (!scanId || !/^[a-z0-9_-]+$/i.test(scanId)) {
        hideLoading('loading');
        showError('error-container', 'No scan ID provided in URL.');
        return;
    }
    
    try {
        const scan = await fetchApi(`/scans/${scanId}`);
        const findings = await fetchApi(`/scans/${scanId}/findings`);
        
        hideLoading('loading');
        document.getElementById('results-content').classList.remove('hidden');
        
        // Populate Summary
        document.getElementById('summary-id').textContent = scan.id;
        document.getElementById('summary-target').textContent = scan.target;
        document.getElementById('summary-profile').textContent = scan.scan_profile.replace('_', ' ');
        
        const statusSpan = document.getElementById('summary-status');
        statusSpan.textContent = scan.status;
        statusSpan.className = `mono-text status-${scan.status.toLowerCase()}`;
        
        if (scan.status === 'COMPLETED') {
            const reportBtn = document.getElementById('btn-report');
            reportBtn.href = `${API_BASE_URL}/scans/${scanId}/report`;
            reportBtn.classList.remove('hidden');
        }
        
        // Populate Stats
        let hostCount = scan.hosts ? scan.hosts.length : 0;
        let portCount = 0;
        if (scan.hosts) {
            scan.hosts.forEach(h => {
                if (h.ports) portCount += h.ports.length;
            });
        }
        let findingCount = findings ? findings.length : 0;
        
        document.getElementById('stat-hosts').textContent = hostCount;
        document.getElementById('stat-ports').textContent = portCount;
        document.getElementById('stat-findings').textContent = findingCount;
        
        // Populate Host Tree
        const visContainer = document.getElementById('network-vis-container');
        if (scan.hosts && scan.hosts.length > 0) {
            let visHtml = '';
            
            scan.hosts.forEach((host, hostIndex) => {
                const hostnameStr = host.hostname ? ` (${escapeHtml(host.hostname)})` : '';
                visHtml += `<div class="tree-host">HOST ${escapeHtml(host.address)}${hostnameStr}</div>`;
                
                if (host.ports && host.ports.length > 0) {
                    host.ports.forEach((port, pIndex) => {
                        const isLast = pIndex === host.ports.length - 1;
                        const branchChar = isLast ? '└──' : '├──';
                        
                        const stateClass = port.state === 'open' ? 'open' : 'closed';
                        const serviceName = escapeHtml(port.service || 'unknown').toUpperCase();
                        
                        visHtml += `
                            <div class="tree-node">
                                <span class="tree-branch">${branchChar}</span>
                                <span class="tree-port">${escapeHtml(port.protocol).toUpperCase()} / ${escapeHtml(port.port)}</span>
                                <span class="tree-state ${stateClass}">[${escapeHtml(port.state).toUpperCase()}]</span>
                                <span class="tree-service">${serviceName}</span>
                            </div>
                        `;
                        
                        // Add product details underneath if available
                        let productStr = port.product ? port.product : '';
                        if (port.version) productStr += ` ${port.version}`;
                        if (port.extrainfo) productStr += ` (${port.extrainfo})`;
                        
                        if (productStr.trim() !== '') {
                            const pipeChar = isLast ? '   ' : '│  ';
                            visHtml += `
                                <div class="tree-node">
                                    <span class="tree-branch">${pipeChar}</span>
                                    <span class="text-muted" style="font-size: 11px;">${escapeHtml(productStr)}</span>
                                </div>
                            `;
                        }
                    });
                } else {
                    visHtml += `
                        <div class="tree-node">
                            <span class="tree-branch">└──</span>
                            <span class="text-muted">No open ports discovered</span>
                        </div>
                    `;
                }
                
                // Add spacing between hosts
                if (hostIndex < scan.hosts.length - 1) {
                    visHtml += `<br>`;
                }
            });
            visContainer.innerHTML = visHtml;
        } else {
            visContainer.innerHTML = '<span class="text-muted">No network topology to display. Scan failed or target is down.</span>';
        }
        
        // Populate Findings
        const findingsContainer = document.getElementById('findings-container');
        if (findings && findings.length > 0) {
            findings.forEach(f => {
                const div = document.createElement('div');
                div.className = `finding-block`;
                
                const badgeClass = escapeHtml(getSeverityClass(f.severity));
                
                div.innerHTML = `
                    <div class="finding-header">
                        <div class="finding-title">${escapeHtml(f.title).toUpperCase()}</div>
                        <span class="badge severity-${badgeClass}">${escapeHtml(f.severity)}</span>
                    </div>
                    <div class="finding-body">
                        <div class="finding-label">Description</div>
                        <div class="finding-desc">${escapeHtml(f.description)}</div>
                        
                        <div class="finding-label">Evidence</div>
                        <div class="finding-evidence">${escapeHtml(f.evidence)}</div>
                        
                        <div class="finding-label">Recommendation</div>
                        <div>${escapeHtml(f.recommendation)}</div>
                    </div>
                `;
                findingsContainer.appendChild(div);
            });
        } else {
            document.getElementById('no-findings').classList.remove('hidden');
        }
        
    } catch (error) {
        hideLoading('loading');
        showError('error-container', 'Failed to load assessment results: ' + error.message);
    }
});
