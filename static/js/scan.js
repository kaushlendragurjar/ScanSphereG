/**
 * ScanSphareG - Frontend Scan Logic
 * Handles scan form submission, results display, and UI interactions
 */

document.addEventListener('DOMContentLoaded', function() {
    initScanTabs();
    initScanForm();
    initHistoryFilters();
    initHistorySearch();
});

/**
 * Initialize scan type tabs
 */
function initScanTabs() {
    const tabs = document.querySelectorAll('.scan-tab');
    const scanTypeInput = document.getElementById('scan-type');
    const scanQuery = document.getElementById('scan-query');
    const hints = {
        hash: document.getElementById('hash-hint'),
        ip: document.getElementById('ip-hint'),
        domain: document.getElementById('domain-hint')
    };

    const placeholders = {
        hash: 'Enter MD5, SHA1, or SHA256 hash',
        ip: 'Enter a public IP address (e.g., 8.8.8.8)',
        domain: 'Enter a domain name (e.g., example.com)'
    };

    tabs.forEach(tab => {
        tab.addEventListener('click', function() {
            const type = this.dataset.type;

            // Update active tab
            tabs.forEach(t => t.classList.remove('active'));
            this.classList.add('active');

            // Update hidden input
            if (scanTypeInput) {
                scanTypeInput.value = type;
            }

            // Update placeholder
            if (scanQuery) {
                scanQuery.placeholder = placeholders[type];
                scanQuery.value = '';
            }

            // Update hints
            Object.keys(hints).forEach(key => {
                if (hints[key]) {
                    hints[key].style.display = key === type ? 'inline' : 'none';
                }
            });

            // Hide any previous results/errors
            hideError();
        });
    });
}

/**
 * Initialize scan form submission
 */
function initScanForm() {
    const form = document.getElementById('scan-form');
    if (!form) return;

    form.addEventListener('submit', async function(e) {
        e.preventDefault();

        const scanBtn = document.getElementById('scan-btn');
        const btnText = scanBtn.querySelector('.btn-text');
        const btnLoading = scanBtn.querySelector('.btn-loading');

        // Show loading state
        btnText.style.display = 'none';
        btnLoading.style.display = 'inline-flex';
        scanBtn.disabled = true;

        hideError();

        try {
            const formData = new FormData(form);
            const response = await fetch('/scan', {
                method: 'POST',
                body: formData
            });

            const data = await response.json();

            if (data.success) {
                displayResults(data.result, data.scan_id);
            } else {
                showError(data.error || 'An error occurred');
            }
        } catch (error) {
            showError('Network error. Please try again.');
            console.error('Scan error:', error);
        } finally {
            // Reset button state
            btnText.style.display = 'inline';
            btnLoading.style.display = 'none';
            scanBtn.disabled = false;
        }
    });
}

/**
 * Display scan results
 */
function displayResults(result, scanId) {
    const resultsSection = document.getElementById('results-section');
    if (!resultsSection) return;

    // Update query display
    const queryDisplay = document.getElementById('result-query');
    if (queryDisplay) {
        queryDisplay.textContent = result.query;
    }

    // Update risk score
    const riskScore = document.getElementById('risk-score');
    const riskCircle = document.getElementById('risk-circle');
    if (riskScore && riskCircle) {
        riskScore.textContent = result.risk_score;

        // Update risk level class
        riskCircle.classList.remove('risk-high', 'risk-medium', 'risk-low', 'risk-clean');
        if (result.risk_score >= 70) {
            riskCircle.classList.add('risk-high');
        } else if (result.risk_score >= 40) {
            riskCircle.classList.add('risk-medium');
        } else if (result.risk_score > 0) {
            riskCircle.classList.add('risk-low');
        } else {
            riskCircle.classList.add('risk-clean');
        }
    }

    // Update detection stats
    const stats = result.stats || {};
    updateStat('stat-malicious', stats.malicious);
    updateStat('stat-suspicious', stats.suspicious);
    updateStat('stat-harmless', stats.harmless);
    updateStat('stat-undetected', stats.undetected);

    // Update details
    displayDetails(result);

    // Update engines
    displayEngines(result.engines);

    // Update report link
    const reportBtn = document.getElementById('view-report-btn');
    if (reportBtn && scanId) {
        reportBtn.href = '/report/' + scanId;
        reportBtn.style.display = 'inline-flex';
    }

    // Show results section
    resultsSection.style.display = 'block';

    // Scroll to results
    resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

/**
 * Update a stat display element
 */
function updateStat(id, value) {
    const elem = document.getElementById(id);
    if (elem) {
        elem.textContent = value || 0;
    }
}

/**
 * Display result details
 */
function displayDetails(result) {
    const detailsContainer = document.getElementById('result-details');
    if (!detailsContainer || !result.details) return;

    let html = '<div class="details-grid">';
    const details = result.details;

    if (result.type === 'file') {
        if (details.file_type) {
            html += createDetailRow('File Type', details.file_type);
        }
        if (details.file_size) {
            html += createDetailRow('File Size', formatBytes(details.file_size));
        }
        if (details.file_name) {
            html += createDetailRow('File Name', escapeHtml(details.file_name));
        }
        if (details.times_submitted) {
            html += createDetailRow('Times Submitted', details.times_submitted);
        }
    } else if (result.type === 'ip') {
        if (details.country) {
            html += createDetailRow('Country', details.country);
        }
        if (details.as_owner) {
            html += createDetailRow('AS Owner', escapeHtml(details.as_owner));
        }
        if (details.asn) {
            html += createDetailRow('ASN', 'AS' + details.asn);
        }
    } else if (result.type === 'domain') {
        if (details.registrar) {
            html += createDetailRow('Registrar', escapeHtml(details.registrar));
        }
        if (details.categories && Object.keys(details.categories).length > 0) {
            const cats = Object.values(details.categories).join(', ');
            html += createDetailRow('Categories', escapeHtml(cats));
        }
    }

    html += '</div>';
    detailsContainer.innerHTML = html;
}

/**
 * Create a detail row HTML
 */
function createDetailRow(label, value) {
    return `
        <div class="detail-item">
            <span class="detail-label">${label}</span>
            <span class="detail-value">${value}</span>
        </div>
    `;
}

/**
 * Display engine results
 */
function displayEngines(engines) {
    const enginesContainer = document.getElementById('result-engines');
    if (!enginesContainer) return;

    if (!engines || engines.length === 0) {
        enginesContainer.innerHTML = '';
        return;
    }

    let html = '<h3 style="margin-bottom: 1rem;">Detection Engines</h3><div class="engines-list">';

    engines.forEach(engine => {
        const categoryClass = engine.category === 'malicious' ? 'malicious' : 'suspicious';
        html += `
            <div class="engine-item engine-${categoryClass}">
                <span class="engine-name">${escapeHtml(engine.engine)}</span>
                <span class="engine-result">${escapeHtml(engine.result || 'Detected')}</span>
                <span class="engine-category ${categoryClass}">${engine.category}</span>
            </div>
        `;
    });

    html += '</div>';
    enginesContainer.innerHTML = html;
}

/**
 * Show error message
 */
function showError(message) {
    const errorDiv = document.getElementById('scan-error');
    if (errorDiv) {
        errorDiv.textContent = message;
        errorDiv.style.display = 'block';
    }
}

/**
 * Hide error message
 */
function hideError() {
    const errorDiv = document.getElementById('scan-error');
    if (errorDiv) {
        errorDiv.style.display = 'none';
    }
}

/**
 * Reset scan form and hide results
 */
function resetScan() {
    const form = document.getElementById('scan-form');
    const resultsSection = document.getElementById('results-section');
    const scanQuery = document.getElementById('scan-query');

    if (form) form.reset();
    if (resultsSection) resultsSection.style.display = 'none';
    if (scanQuery) scanQuery.focus();
    hideError();
}

/**
 * Initialize history filter buttons
 */
function initHistoryFilters() {
    const filterBtns = document.querySelectorAll('.filter-btn');
    const historyItems = document.querySelectorAll('.history-item');

    filterBtns.forEach(btn => {
        btn.addEventListener('click', function() {
            const filter = this.dataset.filter;

            // Update active filter
            filterBtns.forEach(b => b.classList.remove('active'));
            this.classList.add('active');

            // Filter items (client-side for quick filtering)
            historyItems.forEach(item => {
                if (filter === 'all') {
                    item.style.display = 'flex';
                } else {
                    const itemType = item.querySelector('.type-icon').textContent;
                    const typeMap = {
                        'hash': '\uD83D\uDCC4', // File icon
                        'ip': '\uD83C\uDF10',   // Globe icon
                        'domain': '\uD83D\uDD17' // Link icon
                    };
                    item.style.display = itemType === typeMap[filter] ? 'flex' : 'none';
                }
            });
        });
    });
}

/**
 * Initialize history search
 */
function initHistorySearch() {
    const searchInput = document.getElementById('history-search');
    if (!searchInput) return;

    let debounceTimer;

    searchInput.addEventListener('input', function() {
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(() => {
            const query = this.value.toLowerCase();
            const historyItems = document.querySelectorAll('.history-item');

            historyItems.forEach(item => {
                const queryText = item.querySelector('.history-query').textContent.toLowerCase();
                item.style.display = queryText.includes(query) ? 'flex' : 'none';
            });
        }, 300);
    });
}

/**
 * Escape HTML to prevent XSS
 */
function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

/**
 * Format bytes to human readable
 */
function formatBytes(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}
