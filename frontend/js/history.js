document.addEventListener('DOMContentLoaded', async () => {
    await loadHistory();

    // Modal setup
    document.getElementById('btn-cancel-delete').addEventListener('click', closeDeleteModal);
});

let scanToDelete = null;

async function loadHistory() {
    try {
        const scans = await fetchApi('/scans/');
        
        hideLoading('loading');
        document.getElementById('history-content').classList.remove('hidden');
        
        const historyBody = document.getElementById('history-body');
        const emptyState = document.getElementById('empty-state');
        const table = document.getElementById('history-table');
        
        historyBody.innerHTML = ''; // clear existing
        
        if (scans.length === 0) {
            table.parentElement.classList.add('hidden'); // Hide responsive wrapper
            emptyState.classList.remove('hidden');
        } else {
            table.parentElement.classList.remove('hidden');
            emptyState.classList.add('hidden');
            
            scans.forEach(scan => {
                const tr = document.createElement('tr');
                
                // ID (truncated)
                const tdId = document.createElement('td');
                tdId.className = 'mono-text text-muted';
                tdId.textContent = scan.id.substring(0, 8);
                tdId.title = scan.id;
                
                const tdTarget = document.createElement('td');
                tdTarget.className = 'mono-text';
                tdTarget.textContent = scan.target;
                
                const tdProfile = document.createElement('td');
                tdProfile.textContent = scan.scan_profile.replace('_', ' ');
                tdProfile.style.textTransform = 'uppercase';
                tdProfile.style.fontSize = '11px';
                
                const tdStatus = document.createElement('td');
                const statusSpan = document.createElement('span');
                statusSpan.textContent = scan.status;
                statusSpan.className = `badge status-${scan.status.toLowerCase()}`;
                tdStatus.appendChild(statusSpan);
                
                const tdStarted = document.createElement('td');
                tdStarted.textContent = formatDate(scan.started_at);
                
                // Actions
                const tdAction = document.createElement('td');
                tdAction.style.textAlign = 'right';
                
                const aView = document.createElement('a');
                aView.href = `results.html?id=${scan.id}`;
                aView.textContent = 'View';
                aView.className = 'btn btn-primary';
                aView.style.padding = '4px 10px';
                aView.style.marginRight = '8px';
                
                const btnDelete = document.createElement('button');
                btnDelete.textContent = 'Delete';
                btnDelete.className = 'btn';
                btnDelete.style.padding = '4px 10px';
                btnDelete.style.color = 'var(--error)';
                btnDelete.onclick = () => openDeleteModal(scan.id);
                
                tdAction.appendChild(aView);
                tdAction.appendChild(btnDelete);
                
                tr.appendChild(tdId);
                tr.appendChild(tdTarget);
                tr.appendChild(tdProfile);
                tr.appendChild(tdStatus);
                tr.appendChild(tdStarted);
                tr.appendChild(tdAction);
                
                historyBody.appendChild(tr);
            });
        }
    } catch (error) {
        hideLoading('loading');
        showError('error-container', 'Failed to load history: ' + error.message);
    }
}

function openDeleteModal(scanId) {
    scanToDelete = scanId;
    document.getElementById('modal-overlay').classList.remove('hidden');
    
    const confirmBtn = document.getElementById('btn-confirm-delete');
    confirmBtn.onclick = executeDelete;
}

function closeDeleteModal(e) {
    if (e && e.target.id === 'modal-overlay') return; // let buttons handle it or allow overlay click
    scanToDelete = null;
    document.getElementById('modal-overlay').classList.add('hidden');
}

async function executeDelete() {
    if (!scanToDelete) return;
    
    try {
        await fetchApi(`/scans/${scanToDelete}`, {
            method: 'DELETE'
        });
        
        closeDeleteModal();
        
        // Show loading state again
        document.getElementById('history-content').classList.add('hidden');
        showLoading('loading');
        
        // Refresh list
        await loadHistory();
        
    } catch (error) {
        closeDeleteModal();
        alert('Failed to delete scan: ' + error.message);
    }
}
