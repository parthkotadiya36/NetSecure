document.addEventListener('DOMContentLoaded', async () => {
    try {
        const scans = await fetchApi('/scans/');
        
        hideLoading('loading');
        document.getElementById('dashboard-content').classList.remove('hidden');
        
        // Calculate stats
        const total = scans.length;
        mountDrift(scans, id => fetchApi(`/scans/${encodeURIComponent(id)}/drift`));
        const completed = scans.filter(s => s.status === 'COMPLETED').length;
        const running = scans.filter(s => s.status === 'RUNNING' || s.status === 'PENDING').length;
        const failed = scans.filter(s => s.status === 'FAILED').length;
        
        document.getElementById('stat-total').textContent = total;
        document.getElementById('stat-completed').textContent = completed;
        document.getElementById('stat-running').textContent = running;
        document.getElementById('stat-failed').textContent = failed;
        
        // Populate recent scans (top 5)
        const recentBody = document.getElementById('recent-scans-body');
        const emptyState = document.getElementById('empty-state');
        const table = document.getElementById('recent-scans-table');
        
        if (total === 0) {
            table.parentElement.classList.add('hidden');
            emptyState.classList.remove('hidden');
        } else {
            const recent = scans.slice(0, 5);
            recent.forEach(scan => {
                const tr = document.createElement('tr');
                
                const tdTarget = document.createElement('td');
                tdTarget.className = 'mono-text';
                tdTarget.textContent = scan.target;
                
                const tdProfile = document.createElement('td');
                tdProfile.textContent = scan.scan_profile;
                
                const tdStatus = document.createElement('td');
                const statusSpan = document.createElement('span');
                statusSpan.textContent = scan.status;
                statusSpan.className = `badge status-${scan.status.toLowerCase()}`;
                tdStatus.appendChild(statusSpan);
                
                const tdStarted = document.createElement('td');
                tdStarted.textContent = formatDate(scan.started_at);
                
                const tdAction = document.createElement('td');
                tdAction.style.textAlign = 'right';
                const aView = document.createElement('a');
                aView.href = `results.html?id=${scan.id}`;
                aView.textContent = 'View';
                aView.className = 'btn';
                tdAction.appendChild(aView);
                
                tr.appendChild(tdTarget);
                tr.appendChild(tdProfile);
                tr.appendChild(tdStatus);
                tr.appendChild(tdStarted);
                tr.appendChild(tdAction);
                
                recentBody.appendChild(tr);
            });
        }
        
    } catch (error) {
        hideLoading('loading');
        showError('error-container', 'Failed to load assessment metrics: ' + error.message);
    }
});
