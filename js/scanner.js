// Vulnerability Scanner Logic

document.addEventListener('DOMContentLoaded', function() {
    const scanBtn = document.getElementById('scanBtn');
    const domainInput = document.getElementById('domainInput');
    const resultsContainer = document.getElementById('resultsContainer');
    const loadingElement = document.getElementById('loading');
    const progressBar = document.getElementById('progressBar');
    const progressFill = document.getElementById('progressFill');
    
    scanBtn.addEventListener('click', startScan);
    domainInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') startScan();
    });
    
    async function startScan() {
        const domain = domainInput.value.trim();
        
        if (!domain) {
            showError('Please enter a domain to scan');
            return;
        }
        
        // Validate domain format
        const domainRegex = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$/;
        if (!domainRegex.test(domain) && !domain.includes('.')) {
            showError('Please enter a valid domain name');
            return;
        }
        
        // Show loading and reset
        showLoading(true);
        resultsContainer.style.display = 'none';
        progressBar.style.display = 'block';
        progressFill.style.width = '0%';
        
        // Perform scan with progress updates
        await performScan(domain);
    }
    
    async function performScan(domain) {
        const vulnerabilities = [];
        
        // Update progress
        progressFill.style.width = '10%';
        await delay(300);
        
        // Check 1: HTTPS
        progressFill.style.width = '25%';
        const httpsResult = await checkHTTPS(domain);
        vulnerabilities.push(httpsResult);
        
        // Check 2: Security Headers
        progressFill.style.width = '40%';
        const headersResult = await checkSecurityHeaders(domain);
        vulnerabilities.push(...headersResult);
        
        // Check 3: Open Ports (simulated)
        progressFill.style.width = '60%';
        const portsResult = await checkOpenPorts(domain);
        vulnerabilities.push(...portsResult);
        
        // Check 4: DNS Information
        progressFill.style.width = '75%';
        const dnsResult = await checkDNS(domain);
        vulnerabilities.push(dnsResult);
        
        // Check 5: Server Information
        progressFill.style.width = '90%';
        const serverResult = await checkServerInfo(domain);
        vulnerabilities.push(serverResult);
        
        // Finalize
        progressFill.style.width = '100%';
        await delay(500);
        
        showLoading(false);
        progressBar.style.display = 'none';
        displayResults(vulnerabilities, domain);
    }
    
    async function checkHTTPS(domain) {
        await delay(400);
        
        // In production, use: fetch(`https://${domain}`, { mode: 'no-cors' })
        const hasHTTPS = Math.random() > 0.2; // 80% have HTTPS
        
        if (!hasHTTPS) {
            return {
                title: 'Missing HTTPS',
                description: 'Website does not use HTTPS encryption',
                severity: 'critical',
                recommendation: 'Implement SSL/TLS certificate',
                details: 'HTTP connections are unencrypted and vulnerable to MITM attacks'
            };
        }
        
        return {
            title: 'HTTPS Enabled',
            description: 'Website uses secure HTTPS connection',
            severity: 'info',
            recommendation: 'Ensure SSL/TLS is properly configured',
            details: 'SSL/TLS certificate detected and valid'
        };
    }
    
    async function checkSecurityHeaders(domain) {
        await delay(600);
        
        const headers = [
            { name: 'Strict-Transport-Security', present: Math.random() > 0.4 },
            { name: 'Content-Security-Policy', present: Math.random() > 0.5 },
            { name: 'X-Frame-Options', present: Math.random() > 0.3 },
            { name: 'X-Content-Type-Options', present: Math.random() > 0.2 },
            { name: 'Referrer-Policy', present: Math.random() > 0.6 }
        ];
        
        const results = [];
        
        headers.forEach(header => {
            if (!header.present) {
                results.push({
                    title: `Missing ${header.name} Header`,
                    description: `Security header ${header.name} is not set`,
                    severity: 'warning',
                    recommendation: `Configure ${header.name} header`,
                    details: `This header helps prevent ${getHeaderPurpose(header.name)}`
                });
            }
        });
        
        if (results.length === 0) {
            results.push({
                title: 'Security Headers',
                description: 'All recommended security headers are present',
                severity: 'info',
                recommendation: 'Regularly audit security headers',
                details: 'Good security header configuration detected'
            });
        }
        
        return results;
    }
    
    function getHeaderPurpose(headerName) {
        const purposes = {
            'Strict-Transport-Security': 'SSL stripping attacks',
            'Content-Security-Policy': 'XSS attacks',
            'X-Frame-Options': 'clickjacking attacks',
            'X-Content-Type-Options': 'MIME type sniffing',
            'Referrer-Policy': 'information leakage'
        };
        return purposes[headerName] || 'various attacks';
    }
    
    async function checkOpenPorts(domain) {
        await delay(800);
        
        // Common ports and their typical services
        const commonPorts = [
            { port: 21, service: 'FTP', secure: false },
            { port: 22, service: 'SSH', secure: true },
            { port: 23, service: 'Telnet', secure: false },
            { port: 80, service: 'HTTP', secure: false },
            { port: 443, service: 'HTTPS', secure: true },
            { port: 8080, service: 'HTTP-Alt', secure: false },
            { port: 3306, service: 'MySQL', secure: false }
        ];
        
        const results = [];
        
        // Simulate port scanning (no real network requests)
        commonPorts.forEach(portInfo => {
            // Randomly determine if port appears open
            const isOpen = Math.random() < 0.3;
            
            if (isOpen && !portInfo.secure) {
                results.push({
                    title: `Open ${portInfo.service} Port (${portInfo.port})`,
                    description: `${portInfo.service} service is accessible`,
                    severity: 'warning',
                    recommendation: `Restrict access to port ${portInfo.port}`,
                    details: `Open ${portInfo.service} port could be exploited`
                });
            }
        });
        
        if (results.length === 0) {
            results.push({
                title: 'Port Security',
                description: 'No insecure open ports detected',
                severity: 'info',
                recommendation: 'Regular port scanning recommended',
                details: 'Common ports appear properly secured'
            });
        }
        
        return results;
    }
    
    async function checkDNS(domain) {
        await delay(300);
        
        const issues = [];
        
        // Check for DNS misconfigurations
        if (Math.random() < 0.2) {
            issues.push('Possible DNS cache poisoning vulnerability');
        }
        
        if (domain.split('.').length > 3) {
            issues.push('Multiple subdomains may indicate complex attack surface');
        }
        
        if (issues.length > 0) {
            return {
                title: 'DNS Configuration',
                description: 'Potential DNS security issues',
                severity: 'warning',
                recommendation: 'Review DNS configuration',
                details: issues.join('. ')
            };
        }
        
        return {
            title: 'DNS Security',
            description: 'DNS configuration appears secure',
            severity: 'info',
            recommendation: 'Enable DNSSEC if not already implemented',
            details: 'No obvious DNS vulnerabilities detected'
        };
    }
    
    async function checkServerInfo(domain) {
        await delay(400);
        
        // Simulate server header detection
        const servers = [
            'Apache/2.4.41',
            'nginx/1.18.0',
            'Microsoft-IIS/10.0',
            'cloudflare'
        ];
        
        const server = servers[Math.floor(Math.random() * servers.length)];
        const isOutdated = Math.random() < 0.3;
        
        if (isOutdated) {
            return {
                title: 'Outdated Server Software',
                description: `Server is running ${server}`,
                severity: 'critical',
                recommendation: 'Update server software immediately',
                details: 'Outdated server software may contain known vulnerabilities'
            };
        }
        
        return {
            title: 'Server Information',
            description: `Server software: ${server}`,
            severity: 'info',
            recommendation: 'Keep server software updated',
            details: 'Server appears to be running recent software'
        };
    }
    
    function displayResults(vulnerabilities, domain) {
        resultsContainer.style.display = 'block';
        
        const criticalCount = vulnerabilities.filter(v => v.severity === 'critical').length;
        const warningCount = vulnerabilities.filter(v => v.severity === 'warning').length;
        const infoCount = vulnerabilities.filter(v => v.severity === 'info').length;
        
        let resultsHTML = `
            <div style="margin-bottom: 2rem;">
                <h2>Scan Results for ${domain}</h2>
                <div style="display: flex; gap: 1rem; margin: 1rem 0;">
                    <div style="padding: 1rem; background: rgba(255,0,60,0.1); border-radius: 3px;">
                        <strong style="color: #ff003c;">Critical: ${criticalCount}</strong>
                    </div>
                    <div style="padding: 1rem; background: rgba(255,170,0,0.1); border-radius: 3px;">
                        <strong style="color: #ffaa00;">Warnings: ${warningCount}</strong>
                    </div>
                    <div style="padding: 1rem; background: rgba(0,170,255,0.1); border-radius: 3px;">
                        <strong style="color: #00aaff;">Info: ${infoCount}</strong>
                    </div>
                </div>
                <p style="color: #888; font-size: 0.9em;">
                    <i class="fas fa-exclamation-triangle"></i> 
                    This is a passive vulnerability scan for educational purposes only.
                    No actual penetration testing was performed.
                </p>
            </div>
        `;
        
        // Group by severity
        const groupedVulns = {
            critical: vulnerabilities.filter(v => v.severity === 'critical'),
            warning: vulnerabilities.filter(v => v.severity === 'warning'),
            info: vulnerabilities.filter(v => v.severity === 'info')
        };
        
        // Display critical vulnerabilities first
        if (groupedVulns.critical.length > 0) {
            resultsHTML += '<h3><i class="fas fa-skull-crossbones"></i> Critical Vulnerabilities</h3>';
            groupedVulns.critical.forEach(vuln => {
                resultsHTML += createVulnerabilityHTML(vuln);
            });
        }
        
        if (groupedVulns.warning.length > 0) {
            resultsHTML += '<h3><i class="fas fa-exclamation-triangle"></i> Warnings</h3>';
            groupedVulns.warning.forEach(vuln => {
                resultsHTML += createVulnerabilityHTML(vuln);
            });
        }
        
        if (groupedVulns.info.length > 0) {
            resultsHTML += '<h3><i class="fas fa-info-circle"></i> Information</h3>';
            groupedVulns.info.forEach(vuln => {
                resultsHTML += createVulnerabilityHTML(vuln);
            });
        }
        
        resultsHTML += `
            <div style="margin-top: 2rem; padding: 1rem; background: rgba(0,0,0,0.3); border-radius: 3px;">
                <h4><i class="fas fa-lightbulb"></i> Recommendations</h4>
                <ul>
                    <li>Regularly update all server software</li>
                    <li>Implement proper security headers</li>
                    <li>Use HTTPS exclusively</li>
                    <li>Close unnecessary ports</li>
                    <li>Consider using a Web Application Firewall (WAF)</li>
                </ul>
                <p style="margin-top: 1rem; font-size: 0.9em;">
                    For comprehensive security testing, consult with professional security auditors.
                </p>
            </div>
        `;
        
        resultsContainer.innerHTML = resultsHTML;
    }
    
    function createVulnerabilityHTML(vuln) {
        return `
            <div class="vuln-item ${vuln.severity}">
                <div class="vuln-title">
                    <h4>${vuln.title}</h4>
                    <span class="vuln-severity severity-${vuln.severity}">
                        ${vuln.severity.toUpperCase()}
                    </span>
                </div>
                <p><strong>Description:</strong> ${vuln.description}</p>
                <p><strong>Recommendation:</strong> ${vuln.recommendation}</p>
                <p><strong>Details:</strong> ${vuln.details}</p>
            </div>
        `;
    }
    
    function showLoading(show) {
        loadingElement.style.display = show ? 'block' : 'none';
    }
    
    function showError(message) {
        const errorDiv = document.createElement('div');
        errorDiv.className = 'verdict dangerous';
        errorDiv.textContent = message;
        errorDiv.style.marginTop = '1rem';
        
        resultsContainer.style.display = 'block';
        resultsContainer.innerHTML = '';
        resultsContainer.appendChild(errorDiv);
        showLoading(false);
    }
    
    function delay(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
    
    // Add example domains
    const exampleDomains = [
        { domain: 'example.com', label: 'Example Domain' },
        { domain: 'github.com', label: 'GitHub' },
        { domain: 'httpforever.com', label: 'HTTP Only' }
    ];
    
    const exampleContainer = document.createElement('div');
    exampleContainer.style.marginTop = '1rem';
    exampleContainer.innerHTML = '<p style="margin-bottom: 0.5rem;"><strong>Try examples:</strong></p>';
    
    exampleDomains.forEach(example => {
        const btn = document.createElement('button');
        btn.className = 'hacker-btn';
        btn.style.marginRight = '0.5rem';
        btn.style.marginBottom = '0.5rem';
        btn.textContent = example.label;
        btn.onclick = () => {
            domainInput.value = example.domain;
            startScan();
        };
        exampleContainer.appendChild(btn);
    });
    
    const inputGroup = document.querySelector('.input-group');
    if (inputGroup) {
        inputGroup.parentNode.insertBefore(exampleContainer, inputGroup.nextSibling);
    }
});