document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('scan-form');
    const authCheckbox = document.getElementById('authorize');
    const submitBtn = document.getElementById('submit-btn');
    
    const targetInput = document.getElementById('target');
    const targetHelper = document.getElementById('target-helper');
    
    // Target Segmentation Controls (Purely visual, both input types map to the same target field)
    const radioIp = document.getElementById('type-ip');
    const radioHost = document.getElementById('type-host');
    
    radioIp.addEventListener('change', () => {
        if (!targetInput.readOnly) targetInput.placeholder = '192.168.1.10';
    });
    radioHost.addEventListener('change', () => {
        if (!targetInput.readOnly) targetInput.placeholder = 'lab-server';
    });
    
    // Quick Target Shortcuts
    const btnThisComputer = document.getElementById('btn-this-computer');
    const btnLabTarget = document.getElementById('btn-lab-target');
    
    btnThisComputer.addEventListener('click', () => {
        targetInput.value = '127.0.0.1';
        targetInput.readOnly = true;
        radioIp.checked = true;
        targetHelper.textContent = 'Uses the local loopback address (127.0.0.1). Useful for testing NetSecure.';
    });
    
    btnLabTarget.addEventListener('click', () => {
        targetInput.value = '';
        targetInput.readOnly = false;
        targetInput.placeholder = 'Enter lab IP or hostname';
        targetHelper.textContent = 'Use the address assigned to your authorized lab machine.';
        targetInput.focus();
    });
    
    // Double click to reset read-only state if they manually want to type again
    targetInput.addEventListener('dblclick', () => {
        if (targetInput.readOnly) {
            targetInput.readOnly = false;
            targetInput.value = '';
            targetHelper.textContent = 'Enter an authorized IP address or hostname.';
        }
    });

    // Profile Blocks
    const profileBlocks = document.querySelectorAll('.profile-block');
    const profileInput = document.getElementById('profile');
    
    profileBlocks.forEach(block => {
        block.addEventListener('click', () => {
            profileBlocks.forEach(b => b.classList.remove('selected'));
            block.classList.add('selected');
            profileInput.value = block.dataset.profile;
        });
    });
    
    // Enable submit only if authorized
    authCheckbox.addEventListener('change', (e) => {
        submitBtn.disabled = !e.target.checked;
    });
    
    // Form Submission
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        hideError('form-error');
        submitBtn.disabled = true;
        
        const target = targetInput.value.trim();
        const profile = profileInput.value;
        const authorize = authCheckbox.checked;
        
        try {
            const result = await fetchApi('/scans/', {
                method: 'POST',
                body: JSON.stringify({ target, scan_profile: profile, authorize })
            });
            
            // Scan initiated, show status
            document.getElementById('form-container').classList.add('hidden');
            const statusContainer = document.getElementById('status-container');
            statusContainer.classList.remove('hidden');
            
            document.getElementById('status-target').textContent = target;
            document.getElementById('status-profile').textContent = profile.replace('_', ' ');
            
            pollScanStatus(result.id);
            
        } catch (error) {
            showError('form-error', error.message);
            submitBtn.disabled = false;
        }
    });
});

let pollInterval;
async function pollScanStatus(scanId) {
    const statusText = document.getElementById('status-text');
    const statusError = document.getElementById('status-error');
    const spinner = document.getElementById('status-spinner');
    const statusMsg = document.getElementById('status-msg');
    
    pollInterval = setInterval(async () => {
        try {
            const scan = await fetchApi(`/scans/${scanId}`);
            statusText.textContent = scan.status;
            
            if (scan.status === 'RUNNING' || scan.status === 'PENDING') {
                statusText.className = 'status-running mono-text';
                statusText.style.fontWeight = '600';
            }
            
            if (scan.status === 'COMPLETED') {
                clearInterval(pollInterval);
                statusText.className = 'status-completed mono-text';
                statusText.style.fontWeight = '600';
                spinner.classList.add('hidden');
                statusMsg.textContent = 'ASSESSMENT COMPLETED';
                
                setTimeout(() => {
                    window.location.href = `results.html?id=${scanId}`;
                }, 1000);
                
            } else if (scan.status === 'FAILED') {
                clearInterval(pollInterval);
                statusText.className = 'status-failed mono-text';
                statusText.style.fontWeight = '600';
                spinner.classList.add('hidden');
                statusMsg.textContent = 'ASSESSMENT FAILED';
                
                statusError.textContent = scan.error_message || 'Unknown error occurred.';
                statusError.classList.remove('hidden');
            }
            
        } catch (error) {
            console.error("Polling error:", error);
        }
    }, 2000); // Poll every 2 seconds
}
