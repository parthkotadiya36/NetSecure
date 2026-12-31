// Global API Configuration
const API_BASE_URL = 'http://127.0.0.1:8000/api';

// Utility functions
function showError(elementId, message) {
    const errorContainer = document.getElementById(elementId);
    if (!errorContainer) return;
    errorContainer.classList.remove('hidden');
    errorContainer.textContent = message;
}

function hideError(elementId) {
    const errorContainer = document.getElementById(elementId);
    if (errorContainer) errorContainer.classList.add('hidden');
}

function showLoading(elementId) {
    const el = document.getElementById(elementId);
    if (el) el.classList.remove('hidden');
}

function hideLoading(elementId) {
    const el = document.getElementById(elementId);
    if (el) el.classList.add('hidden');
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

// Security: Escapes HTML to prevent XSS
function escapeHtml(unsafe) {
    if (!unsafe) return '';
    return String(unsafe)
         .replace(/&/g, "&amp;")
         .replace(/</g, "&lt;")
         .replace(/>/g, "&gt;")
         .replace(/"/g, "&quot;")
         .replace(/'/g, "&#039;");
}

// Copy to Clipboard utility
async function copyToClipboard(text, btnElement) {
    try {
        await navigator.clipboard.writeText(text);
        if (btnElement) {
            const feedback = btnElement.nextElementSibling;
            if (feedback && feedback.classList.contains('copy-feedback')) {
                feedback.classList.add('show');
                setTimeout(() => feedback.classList.remove('show'), 2000);
            }
        }
    } catch (err) {
        console.error('Failed to copy: ', err);
    }
}

// Fetch wrapper with basic error handling
async function fetchApi(endpoint, options = {}) {
    try {
        const response = await fetch(`${API_BASE_URL}${endpoint}`, {
            headers: { 'Content-Type': 'application/json' },
            ...options
        });
        
        if (!response.ok) {
            let errorMsg = `HTTP Error ${response.status}`;
            try {
                const errorData = await response.json();
                errorMsg = errorData.detail || errorMsg;
            } catch (e) {
                // Ignore json parsing error
            }
            throw new Error(errorMsg);
        }
        
        if (response.status === 204) return null;
        return await response.json();
    } catch (error) {
        console.error('API Error:', error);
        throw error;
    }
}

// Global Workbench Context Loader
async function loadWorkbenchContext() {
    // 1. Load System Status
    const statusApiEl = document.getElementById('status-api');
    const headerStatusEl = document.getElementById('header-system-status');
    const headerDotEl = document.getElementById('header-system-dot');
    
    try {
        const health = await fetchApi('/health');
        if (health && health.status === 'ok') {
            if (statusApiEl) statusApiEl.innerHTML = '<span class="status-dot"></span> Connected';
            if (headerStatusEl) headerStatusEl.textContent = 'API CONNECTED';
        }
    } catch (err) {
        if (statusApiEl) statusApiEl.innerHTML = '<span class="status-dot offline"></span> Offline';
        if (headerStatusEl) headerStatusEl.textContent = 'SYSTEM OFFLINE';
        if (headerDotEl) headerDotEl.classList.add('offline');
    }
    
    // 2. Load Recent Targets
    const recentTargetsList = document.getElementById('recent-targets-list');
    if (!recentTargetsList) return;
    
    try {
        const scans = await fetchApi('/scans/');
        if (scans && scans.length > 0) {
            // Get unique targets
            const uniqueTargets = [...new Set(scans.map(s => s.target))].slice(0, 5);
            
            recentTargetsList.innerHTML = '';
            uniqueTargets.forEach(target => {
                const li = document.createElement('li');
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'target-link';
                button.textContent = target;
                button.addEventListener('click', () => handleTargetClick(target));
                li.append(button);
                recentTargetsList.appendChild(li);
            });
        } else {
            recentTargetsList.innerHTML = '<li class="text-muted">No recent targets</li>';
        }
    } catch (err) {
        recentTargetsList.innerHTML = '<li class="text-error">Failed to load</li>';
    }
}

// Helper for the recent target links
function handleTargetClick(targetStr) {
    // If on scan page, populate. Otherwise copy to clipboard.
    const targetInput = document.getElementById('target');
    if (targetInput) {
        // Find the "Manual Target" radio and select it
        const manualRadio = document.querySelector('input[name="target-type"][value="manual"]');
        if (manualRadio) {
            manualRadio.checked = true;
            manualRadio.dispatchEvent(new Event('change'));
        }
        targetInput.value = targetStr;
        targetInput.focus();
    } else {
        navigator.clipboard.writeText(targetStr);
        // Optionally show a global toast here if needed
    }
}

// Initialize context on DOM load
document.addEventListener('DOMContentLoaded', loadWorkbenchContext);
