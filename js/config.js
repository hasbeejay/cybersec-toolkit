// config.js - API Configuration
const CONFIG = {
    // IP Tracker APIs
    IP_TRACKER: {
        PROVIDER: 'ipapi',
        API_KEY: '', // Add your API key if needed
        ENDPOINTS: {
            ipapi: 'https://ipapi.co/{ip}/json/',
            ipgeolocation: 'https://api.ipgeolocation.io/ipgeo',
            ipwhois: 'http://ipwho.is/{ip}'
        }
    },
    
    // Phishing Detector APIs
    PHISHING: {
        GOOGLE_SAFE_BROWSING_KEY: '', // Add your Google API key
        VIRUSTOTAL_KEY: '420e41289b6ae77a8af504abc0ccf0606d924b05abfecabf9f9c572a8b68fd79', 
        URLSCAN_KEY: '', // Add your urlscan.io API key
        ENDPOINTS: {
            google: 'https://safebrowsing.googleapis.com/v4/threatMatches:find',
            virustotal: 'https://www.virustotal.com/api/v3/urls',
            urlscan: 'https://urlscan.io/api/v1/scan/'
        }
    },
    
    // Vulnerability Scanner APIs
    VULN_SCANNER: {
        SSL_LABS_ENABLED: true,
        SECURITY_HEADERS_ENABLED: true,
        ENDPOINTS: {
            ssllabs: 'https://api.ssllabs.com/api/v3/analyze',
            securityheaders: 'https://securityheaders.com/',
            dns: 'https://dns.google/resolve'
        }
    },
    
    // Application Settings
    APP: {
        MAX_HISTORY_ITEMS: 50,
        AUTO_REFRESH_INTERVAL: 30000, // 30 seconds
        THEME: 'hacker',
        ANIMATIONS_ENABLED: true
    }
};

// Export for use in modules
if (typeof module !== 'undefined' && module.exports) {
    module.exports = CONFIG;
}