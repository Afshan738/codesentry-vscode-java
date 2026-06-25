# CodeSentry Java Security Scanner for VS Code

**AI-powered Java vulnerability detection directly in VS Code**

[![Version](https://img.shields.io/badge/version-0.1.0-blue)](https://marketplace.visualstudio.com/items?itemName=afshanqasim.codesentry-java-scanner)
[![VS Code](https://img.shields.io/badge/VS%20Code-1.80.0+-blue)](https://code.visualstudio.com/)
[![License](https://img.shields.io/badge/license-Proprietary-red)](LICENSE)

---

## FREE TRIAL PERIOD

**Every new user gets 2 months of FULL access!**

Features included during trial:

- All 85+ vulnerability detectors
- AST-based analysis
- Taint tracking
- CWE/OWASP mapping
- Unlimited scans
- Commercial use allowed

> **Your 60-day trial starts when you install.**

---

## Features

### 85+ Java Vulnerability Detectors

| Category      | Detectors                                                       |
| ------------- | --------------------------------------------------------------- |
| **Injection** | SQL Injection, Command Injection, LDAP Injection, Log Injection |
| **Critical**  | JNDI Injection, XXE, Insecure Deserialization, Zip Slip         |
| **Web**       | XSS, Open Redirect, SSRF                                        |
| **Crypto**    | Weak Crypto, Hardcoded Keys, Static IV                          |
| **Auth**      | Session Fixation, Missing Authorization, Weak Random            |
| **Android**   | WebView XSS, Intent Injection, SQLite Injection                 |
| **Quality**   | Hardcoded Credentials, printStackTrace, Empty Catch             |

### Advanced Analysis

- **AST-Based Analysis** — Understands code structure, not just patterns
- **Taint Tracking** — Follows user input to dangerous sinks
- **CWE/OWASP Mapping** — Industry-standard vulnerability references
- **False Positive Reduction** — Context-aware detection

### Privacy-First

- All scanning happens **locally**
- No code is ever sent to the cloud
- No data collection
- Works **offline**

---

## Quick Start

### Installation

1. Open VS Code
2. Go to Extensions (`Ctrl+Shift+X`)
3. Search for `CodeSentry Java Security Scanner`
4. Click **Install**

### Usage

1. Open a Java file in VS Code
2. Press `Ctrl+Shift+J` or click the **CodeSentry** icon in the status bar
3. View vulnerabilities in the **Problems** tab

### Commands

| Command                         | Shortcut       | Description              |
| ------------------------------- | -------------- | ------------------------ |
| `CodeSentry: Scan Java Code`    | `Ctrl+Shift+J` | Scan current Java file   |
| `CodeSentry: Scan Java Project` | —              | Scan entire Java project |
| `CodeSentry: Activate PRO`      | —              | Activate PRO license     |

---

## Settings

| Setting                        | Description                | Default |
| ------------------------------ | -------------------------- | ------- |
| `codesentry.scanOnSave`        | Auto-scan on save          | `false` |
| `codesentry.severityThreshold` | Minimum severity to report | `High`  |
| `codesentry.maxFileSize`       | Max file size (KB)         | `1024`  |

### How to Configure

1. Open VS Code Settings (`Ctrl+,`)
2. Search for `CodeSentry`
3. Adjust settings as needed

---

## Example Output

### Vulnerable Code

```java
public class UserController {
    public User getUser(String userId) {
        String query = "SELECT * FROM users WHERE id = " + userId;
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(query);
        return mapUser(rs);
    }
}
```

### What You'll See

**Problems Tab:**
[Critical] SQL Injection (CWE-89) — Line 4

User-controlled data concatenated into SQL query.

Fix: Use PreparedStatement with ? placeholders
[High] Command Injection (CWE-78) — Line 8

User-controlled input passed to Runtime.exec()

Fix: Use ProcessBuilder with argument list

---

## License

This software is proprietary and confidential.

| Tier           | Details                                       |
| -------------- | --------------------------------------------- |
| **Free Trial** | 2 months of full access                       |
| **FREE**       | Basic Java scanning (10 detectors, 100 lines) |
| **PRO**        | Full features, 85+ detectors, all languages   |

See [LICENSE](LICENSE) for details.

---

## FAQ

**Q: Is CodeSentry free?**  
A: Yes. You get a 2-month free trial with full features. After that, a FREE tier remains available with basic features.

**Q: Does my code leave my machine?**  
A: Never. All scanning happens locally. Your code never leaves your machine.

**Q: What Java versions are supported?**  
A: Java 8, 11, 17, and 21.

**Q: What about other languages?**  
A: Currently Java only. Python, JavaScript, and Kotlin coming soon in PRO tier.

**Q: How do I activate PRO?**  
A: After the free trial, purchase a license from our website and enter the key in VS Code.

---

## Changelog

### v0.1.0 (Initial Release)

- 85+ Java vulnerability detectors
- AST-based analysis
- Taint tracking
- CWE/OWASP mapping
- 2-month free trial
- VS Code integration
- Status bar indicator
- Project scanning

---

## Report Issues

Found a bug or have a suggestion? Please contact afshanqasim349@gmail.com

---

## Contact

- **Email:** afshanqasim349@gmail.com
- **GitHub:** [@Afshan738](https://github.com/Afshan738)

---

## Acknowledgments

- Built with **Python** and **TypeScript**
- Powered by [`javalang`](https://github.com/c2nes/javalang) for AST parsing
- Inspired by [OWASP Top 10](https://owasp.org/www-project-top-ten/) and [CWE Top 25](https://cwe.mitre.org/top25/)

---

<p align="center">Made by <a href="https://github.com/Afshan738">Afshan Qasim</a></p>
