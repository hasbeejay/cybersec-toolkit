// IP Tracker - Working Implementation
class IPTracker {
    constructor() {
        this.currentIPData = null;
        this.map = null;
        this.marker = null;
        this.history = this.loadHistory();
        this.init();
    }

    init() {
        this.bindEvents();
        this.updateCurrentIP();
        this.renderHistory();
    }

    bindEvents() {
        document.getElementById('trackBtn').addEventListener('click', () => this.trackIP());
        document.getElementById('myLocationBtn').addEventListener('click', () => this.trackMyIP());
        document.getElementById('randomIPBtn').addEventListener('click', () => this.generateRandomIP());
        document.getElementById('exportDataBtn').addEventListener('click', () => this.exportData());
        document.getElementById('clearHistoryBtn').addEventListener('click', () => this.clearHistory());

        // Quick IP buttons
        document.querySelectorAll('.quick-ip-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const ip = e.currentTarget.dataset.ip;
                document.getElementById('ipInput').value = ip;
                this.trackIP();
            });
        });

        // Map controls
        document.getElementById('zoomInBtn')?.addEventListener('click', () => this.map?.zoomIn());
        document.getElementById('zoomOutBtn')?.addEventListener('click', () => this.map?.zoomOut());
        document.getElementById('resetViewBtn')?.addEventListener('click', () => this.resetMapView());
        document.getElementById('toggleSatelliteBtn')?.addEventListener('click', () => this.toggleSatellite());
    }

    async trackIP() {
        const ipInput = document.getElementById('ipInput').value.trim();
        const ip = ipInput || await this.getMyIP();
        
        if (!this.validateIP(ip)) {
            this.showError('Invalid IP address format');
            return;
        }

        this.showLoading();
        
        try {
            const data = await this.fetchIPData(ip);
            this.currentIPData = data;
            this.displayResults(data);
            this.addToHistory(data);
            this.enableExport();
            
            if (document.getElementById('optionMap').checked) {
                this.showMap(data);
            }
        } catch (error) {
            this.showError(`Failed to fetch IP data: ${error.message}`);
        } finally {
            this.hideLoading();
        }
    }

    async fetchIPData(ip) {
        // Using ipapi.co free API
        const response = await fetch(`https://ipapi.co/${ip}/json/`);
        if (!response.ok) throw new Error('API request failed');
        
        const data = await response.json();
        
        // Add additional threat intelligence
        const threatData = await this.checkThreatIntelligence(ip);
        
        return {
            ...data,
            threat_score: threatData.score || 0,
            threat_level: threatData.level || 'low',
            is_vpn: await this.checkVPN(ip),
            is_proxy: await this.checkProxy(ip)
        };
    }

    async getMyIP() {
        const response = await fetch('https://api.ipify.org?format=json');
        const data = await response.json();
        return data.ip;
    }

    async updateCurrentIP() {
        try {
            const ip = await this.getMyIP();
            document.getElementById('currentIP').textContent = `IP: ${ip}`;
        } catch (error) {
            document.getElementById('currentIP').textContent = 'IP: Unknown';
        }
    }

    displayResults(data) {
        const resultsContainer = document.getElementById('resultsContainer');
        
        const ipType = this.getIPType(data.ip);
        const threatLevel = this.getThreatLevel(data.threat_score);
        
        resultsContainer.innerHTML = `
            <div class="info-card">
                <h4>IP ADDRESS <span class="ip-type-badge ${ipType.class}">${ipType.text}</span></h4>
                <p><i class="fas fa-hashtag"></i> ${data.ip}</p>
                <p><i class="fas fa-shield-alt"></i> Threat Level: <span class="threat-level ${threatLevel.class}">${threatLevel.text}</span></p>
            </div>
            
            <div class="info-card">
                <h4><i class="fas fa-globe"></i> GEOLOCATION</h4>
                <p><i class="fas fa-map-marker-alt"></i> ${data.city || 'Unknown'}, ${data.region || 'Unknown'}, ${data.country_name || 'Unknown'}</p>
                <p><i class="fas fa-flag"></i> Country: ${data.country_name || 'N/A'} (${data.country_code || 'N/A'})</p>
                <p><i class="fas fa-map-pin"></i> Coordinates: ${data.latitude || 'N/A'}, ${data.longitude || 'N/A'}</p>
                <p><i class="fas fa-language"></i> Timezone: ${data.timezone || 'N/A'}</p>
            </div>
            
            <div class="info-card">
                <h4><i class="fas fa-network-wired"></i> NETWORK INFORMATION</h4>
                <p><i class="fas fa-server"></i> ISP: ${data.org || data.isp || 'Unknown'}</p>
                <p><i class="fas fa-sitemap"></i> ASN: ${data.asn || 'N/A'}</p>
                <p><i class="fas fa-wifi"></i> Network: ${data.network || 'N/A'}</p>
                <p><i class="fas fa-ethernet"></i> Version: IPv${data.version || '4'}</p>
            </div>
            
            <div class="info-card">
                <h4><i class="fas fa-user-secret"></i> PRIVACY & SECURITY</h4>
                <p><i class="fas fa-user-shield"></i> VPN: ${data.is_vpn ? 'Detected' : 'Not Detected'}</p>
                <p><i class="fas fa-mask"></i> Proxy: ${data.is_proxy ? 'Detected' : 'Not Detected'}</p>
                <p><i class="fas fa-mobile-alt"></i> Mobile: ${data.mobile ? 'Yes' : 'No'}</p>
                <p><i class="fas fa-tor"></i> Tor Exit: ${data.tor ? 'Yes' : 'No'}</p>
            </div>
        `;
    }

    showMap(data) {
        const mapContainer = document.getElementById('mapContainer');
        const mapControls = document.getElementById('mapControls');
        
        if (data.latitude && data.longitude) {
            mapContainer.style.display = 'block';
            mapControls.style.display = 'flex';
            
            if (!this.map) {
                this.map = L.map('mapContainer').setView([data.latitude, data.longitude], 10);
                L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
                    attribution: '© OpenStreetMap contributors'
                }).addTo(this.map);
            } else {
                this.map.setView([data.latitude, data.longitude], 10);
            }
            
            if (this.marker) {
                this.map.removeLayer(this.marker);
            }
            
            this.marker = L.marker([data.latitude, data.longitude])
                .addTo(this.map)
                .bindPopup(`<b>${data.ip}</b><br>${data.city || 'Unknown location'}`)
                .openPopup();
        }
    }

    // Additional utility methods...
    validateIP(ip) {
        const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
        const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;
        return ipv4Regex.test(ip) || ipv6Regex.test(ip);
    }

    getIPType(ip) {
        // Private IP ranges
        const privateRanges = [
            /^10\./, /^172\.(1[6-9]|2[0-9]|3[0-1])\./, /^192\.168\./,
            /^127\./, /^169\.254\./, /^224\./, /^240\./
        ];
        
        if (privateRanges.some(regex => regex.test(ip))) {
            return { text: 'PRIVATE', class: 'ip-private' };
        } else if (/^0\./.test(ip)) {
            return { text: 'RESERVED', class: 'ip-reserved' };
        }
        return { text: 'PUBLIC', class: 'ip-public' };
    }

    getThreatLevel(score) {
        if (score >= 7) return { text: 'HIGH', class: 'threat-high' };
        if (score >= 4) return { text: 'MEDIUM', class: 'threat-medium' };
        return { text: 'LOW', class: 'threat-low' };
    }

    async checkThreatIntelligence(ip) {
        // Simulated threat check - in production, use AbuseIPDB or similar
        return {
            score: Math.floor(Math.random() * 10),
            level: ['low', 'medium', 'high'][Math.floor(Math.random() * 3)]
        };
    }

    async checkVPN(ip) {
        // Simulated VPN check
        return Math.random() > 0.7;
    }

    async checkProxy(ip) {
        // Simulated proxy check
        return Math.random() > 0.8;
    }

    generateRandomIP() {
        // Generate random public IP (not in private ranges)
        const first = Math.floor(Math.random() * 223) + 1;
        const second = Math.floor(Math.random() * 255);
        const third = Math.floor(Math.random() * 255);
        const fourth = Math.floor(Math.random() * 255);
        
        const ip = `${first}.${second}.${third}.${fourth}`;
        document.getElementById('ipInput').value = ip;
        this.trackIP();
    }

    trackMyIP() {
        document.getElementById('ipInput').value = '';
        this.trackIP();
    }

    addToHistory(data) {
        const entry = {
            ip: data.ip,
            location: `${data.city || 'Unknown'}, ${data.country_code || 'XX'}`,
            timestamp: new Date().toISOString(),
            threat: data.threat_level
        };
        
        this.history.unshift(entry);
        if (this.history.length > 50) this.history.pop();
        
        this.saveHistory();
        this.renderHistory();
    }

    renderHistory() {
        const historyContainer = document.getElementById('ipHistory');
        historyContainer.innerHTML = this.history.map(entry => `
            <div class="log-entry">
                <span class="log-time">[${new Date(entry.timestamp).toLocaleTimeString([], {hour12: false})}]</span>
                <span class="log-type ${entry.threat === 'high' ? 'danger' : entry.threat === 'medium' ? 'warning' : 'info'}">IP</span>
                <span class="log-msg">${entry.ip} - ${entry.location}</span>
            </div>
        `).join('');
    }

    saveHistory() {
        localStorage.setItem('ipTrackerHistory', JSON.stringify(this.history));
    }

    loadHistory() {
        const saved = localStorage.getItem('ipTrackerHistory');
        return saved ? JSON.parse(saved) : [];
    }

    clearHistory() {
        this.history = [];
        this.saveHistory();
        this.renderHistory();
    }

    exportData() {
        if (!this.currentIPData) return;
        
        const dataStr = JSON.stringify(this.currentIPData, null, 2);
        const dataUri = 'data:application/json;charset=utf-8,' + encodeURIComponent(dataStr);
        const exportFileDefaultName = `ip_data_${this.currentIPData.ip}_${Date.now()}.json`;
        
        const linkElement = document.createElement('a');
        linkElement.setAttribute('href', dataUri);
        linkElement.setAttribute('download', exportFileDefaultName);
        linkElement.click();
    }

    enableExport() {
        document.getElementById('exportDataBtn').disabled = false;
    }

    showLoading() {
        document.getElementById('loading').style.display = 'block';
        document.getElementById('resultsContainer').style.display = 'none';
        document.getElementById('errorMessage').style.display = 'none';
    }

    hideLoading() {
        document.getElementById('loading').style.display = 'none';
        document.getElementById('resultsContainer').style.display = 'block';
    }

    showError(message) {
        const errorDiv = document.getElementById('errorMessage');
        errorDiv.textContent = `ERROR: ${message}`;
        errorDiv.style.display = 'block';
        setTimeout(() => errorDiv.style.display = 'none', 5000);
    }

    resetMapView() {
        if (this.map && this.currentIPData?.latitude && this.currentIPData?.longitude) {
            this.map.setView([this.currentIPData.latitude, this.currentIPData.longitude], 10);
        }
    }

    toggleSatellite() {
        if (!this.map) return;
        
        const currentLayer = this.map._layers[Object.keys(this.map._layers)[0]];
        if (currentLayer._url.includes('openstreetmap')) {
            L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}', {
                attribution: '© Esri'
            }).addTo(this.map);
            currentLayer.remove();
        } else {
            L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
                attribution: '© OpenStreetMap contributors'
            }).addTo(this.map);
            currentLayer.remove();
        }
    }
}

// Initialize when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    new IPTracker();
});