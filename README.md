# OggyX – Initial Check Scanning Tool

OggyX is a Bash-based initial check scanning tool that uses httpx, openssl, and testssl to scan domains and generate a clean HTML security report.

---

## What It Does

- Checks host accessibility (HTTP status)
- Detects exposed server banners
- Extracts SSL certificate details
- Validates certificate expiry
- Scans TLS protocols & ciphers
- Detects known TLS vulnerabilities
- Assigns automatic risk level
- Generates poc-ready HTML report

---

## Usage

Basic scan:

```./oggyx.sh subdomains.txt```

Verbose mode:

```./oggyx.sh subdomains.txt -v```

-v shows detailed TLS protocol, cipher, and vulnerability output in the terminal.

---

## HTML Output

Generates:

oggyx_<client>_<date>.html

Each domain section includes:

- Accessibility status
- Server banner exposure
- Certificate details (with expiry check)
- TLS configuration findings
- Highlighted vulnerabilities
- Risk badge: [OK], [CHECK], [REVIEW]

---

## Risk Calculation

Risk is flag-based with priority logic:

REVIEW (High)
- Certificate expired
- TLS vulnerability detected

CHECK (Medium)
- Certificate expires within 60 days
- Weak ciphers or configuration

OK
- No issues detected

Priority order:

Expired OR Vulnerable → REVIEW  
Expiring Soon OR Weak → CHECK  
Else → OK  

---

OggyX is designed for quick inital audit, security assessments, and client reporting with minimal false positives.
