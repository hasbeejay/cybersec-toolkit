// Main JavaScript for CyberSec Toolkit

document.addEventListener('DOMContentLoaded', function() {
    // Update hacker time display
    function updateHackerTime() {
        const now = new Date();
        const timeString = now.toLocaleTimeString('en-US', {
            hour12: false,
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
        
        const timeElement = document.getElementById('hackerTime');
        if (timeElement) {
            timeElement.textContent = timeString;
            
            // Add glitch effect randomly
            if (Math.random() < 0.1) {
                timeElement.style.textShadow = '0 0 10px #ff003c';
                setTimeout(() => {
                    timeElement.style.textShadow = 'none';
                }, 100);
            }
        }
    }
    
    // Update time every second
    updateHackerTime();
    setInterval(updateHackerTime, 1000);
    
    // Random system stats updates
    function updateSystemStats() {
        const threats = document.getElementById('threatsCount');
        const scans = document.getElementById('activeScans');
        const users = document.getElementById('anonUsers');
        
        if (threats) {
            const current = parseInt(threats.textContent.replace(/,/g, ''));
            threats.textContent = (current + Math.floor(Math.random() * 5)).toLocaleString();
        }
        
        if (scans) {
            const scanCount = 40 + Math.floor(Math.random() * 10);
            scans.textContent = scanCount;
        }
    }
    
    // Update stats every 30 seconds
    setInterval(updateSystemStats, 30000);
    
    // Terminal typing effect
    function initTypewriter() {
        const typewriter = document.querySelector('.typewriter');
        if (typewriter) {
            const lines = typewriter.querySelectorAll('p');
            lines.forEach((line, index) => {
                setTimeout(() => {
                    line.style.animation = 'typing 1s steps(40, end) forwards';
                }, index * 1000);
            });
        }
    }
    
    initTypewriter();
    
    // Add terminal-like blinking cursor to inputs
    const inputs = document.querySelectorAll('.terminal-input');
    inputs.forEach(input => {
        input.addEventListener('focus', function() {
            this.style.caretColor = '#ff003c';
        });
    });
    
    // Simulate network activity
    function simulateNetworkActivity() {
        const activityLog = document.querySelector('.activity-log');
        if (activityLog && Math.random() < 0.3) {
            const activities = [
                { type: 'info', msg: 'System health check passed' },
                { type: 'success', msg: 'Security protocols updated' },
                { type: 'warning', msg: 'Unusual network activity detected' },
                { type: 'info', msg: 'Database synchronization complete' }
            ];
            
            const activity = activities[Math.floor(Math.random() * activities.length)];
            const time = new Date().toLocaleTimeString('en-US', { hour12: false });
            
            const logEntry = document.createElement('div');
            logEntry.className = 'log-entry';
            logEntry.innerHTML = `
                <span class="log-time">[${time}]</span>
                <span class="log-type ${activity.type}">${activity.type.toUpperCase()}</span>
                <span class="log-msg">${activity.msg}</span>
            `;
            
            activityLog.prepend(logEntry);
            
            // Keep only last 4 entries
            const entries = activityLog.querySelectorAll('.log-entry');
            if (entries.length > 4) {
                entries[entries.length - 1].remove();
            }
        }
    }
    
    // Add random network activity every 10-30 seconds
    setInterval(simulateNetworkActivity, 10000 + Math.random() * 20000);
    
    // Add glitch effect to header on hover
    const glitchHeader = document.querySelector('.glitch-header h1');
    if (glitchHeader) {
        glitchHeader.addEventListener('mouseenter', function() {
            this.style.animation = 'none';
            setTimeout(() => {
                this.style.animation = '';
            }, 100);
        });
    }
});