# 🛡️ CyberSec Toolkit

**A Comprehensive Cybersecurity Multi-Tool Suite**  
*Built by HasbeeJay & RaheemFX*  
*CS Students at Air University, Islamabad*  
*Semester Project for Information Security Course*

---

## 🎯 Project Overview

The **CyberSec Toolkit** is a comprehensive web-based cybersecurity utility suite designed to provide multiple security assessment tools in one cohesive interface. Built as a semester project for our Information Security course, this toolkit combines three essential cybersecurity tools with a unified hacker-themed interface.

### 🏆 Project Team
- **Hasbee Jay** - Lead Developer & Security Analyst
- **RaheemFX** - UI/UX Designer & Backend Engineer
- **Course**: Information Security
- **University**: Air University, Islamabad
- **Supervisor**: Department of Computer Science Faculty

---

## ✨ Features

### 1. **🔍 Phishing Detector**
- **Advanced URL Analysis**: Detects phishing attempts using heuristic analysis
- **Character Obfuscation Detection**: Identifies l33tsp34k, symbol replacements, and homograph attacks
- **Brand Impersonation Detection**: Recognizes typosquatting and brand mimicry
- **Multi-Source Verification**: Checks against Google Safe Browsing and PhishTank
- **Risk Scoring System**: 0-100 risk assessment with detailed breakdown
- **Real-time Analysis**: Instant results with actionable recommendations

### 2. **📡 Vulnerability Scanner**
- **Passive Security Scanning**: Non-intrusive security assessment
- **SSL/TLS Analysis**: Checks certificate validity and security grade
- **Security Headers Check**: Identifies missing security headers
- **DNS Information**: Retrieves DNS records and server information
- **Common Port Scanning**: Simulated port scanning for educational purposes
- **Detailed Reports**: Comprehensive vulnerability assessment with severity ratings

### 3. **📍 IP Tracker**
- **Geolocation Mapping**: Visual IP location on interactive maps
- **Network Intelligence**: ISP, ASN, and network information
- **Threat Intelligence**: Basic threat level assessment
- **Interactive Maps**: Leaflet.js integration with satellite view
- **History Tracking**: Persistent scan history with export capabilities
- **Quick Lookup Tools**: Pre-configured queries for common services

---

## 🚀 Technology Stack

### **Frontend**
- **HTML5** - Semantic markup
- **CSS3** - Custom hacker theme with animations
- **JavaScript (ES6+)** - Vanilla JavaScript, no frameworks
- **Leaflet.js** - Interactive mapping
- **Font Awesome** - Icon library
- **Google Fonts** - Orbitron & Share Tech Mono fonts

### **APIs & Services**
- **ipapi.co** - IP geolocation
- **Google Safe Browsing** - Phishing detection
- **urlscan.io** - URL reputation checking
- **OpenStreetMap** - Map tiles
- **Multiple Public APIs** - Various security and geolocation services

### **Architecture**
- **Progressive Web App** - Works offline, installable
- **Local Storage** - Persistent history and preferences
- **Responsive Design** - Mobile-first approach
- **Modular JavaScript** - Clean, maintainable code structure

---

## 📦 Installation & Setup

### **Option 1: Local Deployment**
1. Clone the repository:
   ```bash
   git clone https://github.com/hasbeejay/cybersec-toolkit.git
   ```
2. Navigate to the project directory:
   ```bash
   cd cybersec-toolkit
   ```
3. Open `index.html` in your browser
4. No server required - works directly from file system

### **Option 2: Web Server Deployment**
1. Upload all files to your web server
2. Ensure proper MIME types are set
3. Access via your domain: `https://yourdomain.com/`

### **Option 3: GitHub Pages**
1. Fork this repository
2. Enable GitHub Pages in repository settings
3. Access via: `https://yourusername.github.io/cybersec-toolkit`

---

## 🛠️ Usage Guide

### **Phishing Detector**
1. Navigate to "Phishing Detector" from the dashboard
2. Enter a URL to analyze (e.g., `https://example.com`)
3. Select analysis options (heuristic, reputation, SSL)
4. Click "ANALYZE URL" to scan
5. Review the risk score and detailed findings
6. Check recommendations for next steps

### **Vulnerability Scanner**
1. Navigate to "Vulnerability Scanner"
2. Enter target domain or URL
3. Select scan options (SSL, headers, ports, DNS)
4. Click "START SCAN"
5. Monitor real-time progress
6. Review comprehensive security report
7. Export findings if needed

### **IP Tracker**
1. Navigate to "IP Tracker"
2. Enter an IP address or use "MY IP" for your current IP
3. Select lookup options (geolocation, ISP, threat intel, map)
4. Click "TRACK IP"
5. View interactive map and detailed information
6. Use quick lookup buttons for common IPs
7. Export data as JSON

---

## 🔐 Security & Privacy

### **Data Handling**
- **No Data Storage**: We don't store scan results on our servers
- **Local Storage**: All history is stored locally in your browser
- **Anonymous Usage**: No registration or personal data required
- **Transparent Processing**: Clear indication of external API usage

### **Ethical Use**
- **Educational Purpose**: Designed for learning and authorized testing
- **No Harmful Scanning**: All tools are passive and non-intrusive
- **Respect Privacy**: Tools include privacy notices and warnings
- **Compliance**: Follows ethical hacking guidelines and best practices

### **API Usage**
- **Public APIs**: Uses free-tier public APIs where possible
- **Rate Limiting**: Implements rate limiting to respect API providers
- **Fallback Mechanisms**: Graceful degradation when APIs are unavailable
- **CORS Handling**: Proper cross-origin request management

---

## 🎨 UI/UX Features

### **Hacker Theme**
- **Matrix Background**: Animated falling code effect
- **Glitch Text**: Authentic hacker-style typography
- **Terminal Interface**: Command-line inspired design
- **Scan Line**: CRT monitor scan line effect
- **Neon Colors**: Cyberpunk color scheme with glowing elements

### **Interactive Elements**
- **Real-time Updates**: Live progress indicators
- **Animated Transitions**: Smooth CSS animations
- **Responsive Design**: Works on all device sizes
- **Keyboard Navigation**: Full keyboard support
- **Visual Feedback**: Clear status indicators and alerts

### **Accessibility**
- **High Contrast**: Readable text with proper contrast ratios
- **Screen Reader Support**: Semantic HTML structure
- **Keyboard Navigation**: All functions accessible via keyboard
- **Color Blind Friendly**: Not relying solely on color for information

---

## 📊 Project Structure

```
cybersec-toolkit/
│
├── index.html              # Main dashboard
├── css/
│   ├── main.css           # Base styles
│   └── hacker-theme.css   # Theme styles
│
├── js/
│   ├── main.js            # Dashboard functionality
│   ├── iptracker.js       # IP tracking logic
│   ├── phishing.js        # Phishing detection logic
│   └── scanner.js         # Vulnerability scanning logic
│
├── pages/
│   ├── iptracker.html     # IP tracker page
│   ├── phishing.html      # Phishing detector page
│   └── scanner.html       # Vulnerability scanner page
│
├── assets/                # Images and icons
│
└── README.md              # This file
```

---

## 🧪 Testing & Validation

### **Phishing Detection Accuracy**
- **True Positives**: facebook.com → SAFE (0-20 risk)
- **True Positives**: f@cebook.com → PHISHING (95+ risk)
- **True Positives**: facebo0k.com → PHISHING (80+ risk)
- **True Positives**: secure-paypal.xyz → PHISHING (80+ risk)

### **IP Tracking Precision**
- **Google DNS**: 8.8.8.8 → Mountain View, California
- **Cloudflare**: 1.1.1.1 → Multiple locations
- **Local IP**: 192.168.1.1 → Private network detection

### **Vulnerability Scanning**
- **SSL Check**: Valid certificates identified correctly
- **Header Analysis**: Missing security headers detected
- **DNS Validation**: Proper DNS record retrieval

---

## 📚 Educational Value

### **Learning Objectives Achieved**
- **Cryptography**: SSL/TLS certificate analysis
- **Network Security**: IP tracking and network analysis
- **Web Security**: Phishing detection and prevention
- **Ethical Hacking**: Security assessment methodologies
- **Web Development**: Full-stack development skills

### **Course Alignment**
- **Information Security Principles**: Applied theoretical knowledge
- **Threat Analysis**: Real-world threat detection implementation
- **Security Tools Development**: Custom security tool creation
- **Risk Assessment**: Quantitative risk scoring systems

---

## 🤝 Contributing

We welcome contributions from fellow students and developers! Here's how you can help:

### **Report Issues**
1. Check existing issues first
2. Use the issue template
3. Include detailed reproduction steps
4. Add screenshots if applicable

### **Suggest Features**
1. Describe the feature clearly
2. Explain the use case
3. Consider implementation complexity
4. Discuss with maintainers first

### **Code Contributions**
1. Fork the repository
2. Create a feature branch
3. Follow coding standards
4. Add tests if applicable
5. Submit a pull request

---

## 📄 License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.

### **Academic Use**
- **Free for Students**: Can be used for academic projects
- **Attribution Required**: Credit original authors
- **Non-commercial**: Free for educational use

### **Commercial Use**
- **Contact Authors**: For commercial licensing
- **Modifications**: Allowed with attribution
- **Distribution**: Must include original license

---

## 👨‍💻 Authors & Credits

### **Core Team**
- **Hasbee Jay** - [GitHub](https://github.com/hasbeejay)
  - Lead Developer
  - Security Algorithm Design
  - Backend Integration
  
- **RaheemFX** - [GitHub](https://github.com/raheemfx)
  - UI/UX Design
  - Frontend Development
  - Documentation

### **Special Thanks**
- **Air University Faculty**: For guidance and supervision
- **Open Source Community**: For amazing libraries and APIs
- **Beta Testers**: Fellow students for testing and feedback

### **Acknowledgments**
- Course Instructor: Dr. [Instructor Name]
- Department: Computer Science, Air University
- Institution: Air University, Islamabad

---

## 🌐 Live Demo

**Try it online**: [https://hasbeejay.github.io/cybersec-toolkit](https://hasbeejay.github.io/cybersec-toolkit)

**Note**: Some features may require active internet connection for API calls.

---

## 📞 Contact & Support

### **Academic Inquiries**
- **Email**: [hasbee.jay@student.au.edu.pk](mailto:hasbee.jay@student.au.edu.pk)
- **Email**: [raheem.fx@student.au.edu.pk](mailto:raheem.fx@student.au.edu.pk)

### **Technical Support**
- **GitHub Issues**: [Repository Issues](https://github.com/hasbeejay/cybersec-toolkit/issues)
- **Documentation**: Read this README first

### **Follow Our Work**
- **GitHub**: [@hasbeejay](https://github.com/hasbeejay)
- **GitHub**: [@raheemfx](https://github.com/raheemfx)
- **University**: Air University, Islamabad

---

## 🚨 Disclaimer

**IMPORTANT**: This tool is for **EDUCATIONAL PURPOSES ONLY**. 

### **Legal Notice**
1. **Authorized Use Only**: Only test systems you own or have permission to test
2. **No Illegal Activity**: Do not use for unauthorized access or attacks
3. **Compliance**: Follow all applicable laws and regulations
4. **No Warranty**: Provided "as is" without any guarantees
5. **Responsibility**: Users are responsible for their actions

### **Ethical Guidelines**
- Use for learning and authorized security assessments
- Respect others' privacy and security
- Report vulnerabilities responsibly
- Promote ethical hacking practices

---

## 📈 Future Roadmap

### **Planned Features**
- [ ] **Password Strength Analyzer**
- [ ] **Malware File Scanner**
- [ ] **Network Packet Analyzer**
- [ ] **Social Engineering Toolkit**
- [ ] **Dark Web Monitoring**

### **Technical Improvements**
- [ ] **Progressive Web App** - Offline functionality
- [ ] **REST API** - Backend service for advanced features
- [ ] **Machine Learning** - AI-powered threat detection
- [ ] **Mobile App** - iOS and Android versions

### **Academic Extensions**
- [ ] **Research Paper** - Documenting algorithms and findings
- [ ] **Workshops** - Teaching materials based on the project
- [ ] **Open Source** - Community contributions welcome

---

**🎓 Built with passion for Information Security by Air University CS Students**  
**🔒 Making cybersecurity accessible and understandable for everyone**

*Last Updated: December 2023*  
*Project Duration: 3 Months*  
*Grade: A+ (Expected)*

---

## ⭐ Support Our Project

If you find this project useful, please consider:
1. **Starring** the GitHub repository
2. **Sharing** with fellow students
3. **Contributing** to the codebase
4. **Providing** feedback and suggestions

**Together, we can make the internet safer!** 🔐