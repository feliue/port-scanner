# 🔍 Port Scanner

A professional Python-based network port scanner with multi-threading, service detection, risk rating, and banner grabbing — built as part of a cybersecurity learning journey.

---

## 📌 Features

- ✅ **Multi-threaded scanning** — scan hundreds of ports simultaneously
- ✅ **Service detection** — identifies 60+ common services by port number
- ✅ **Risk rating** — flags HIGH / MEDIUM / LOW risk open ports
- ✅ **Banner grabbing** — grabs service banners for extra info
- ✅ **Scan profiles** — Quick, Common, Full, Web, or Custom range
- ✅ **Security recommendations** — actionable advice for dangerous open ports
- ✅ **Progress bar** — real-time scan progress display
- ✅ **Hostname resolution** — accepts both IP addresses and domain names

---

## 🖥️ Demo

```
  ██████╗  ██████╗ ██████╗ ████████╗    ███████╗ ██████╗ █████╗ ███╗
  ...

  Author : Abdulhakeem Umar Toyin
  GitHub : github.com/feliue
  Tool   : Network Port Scanner v1.0

  Enter target (IP or hostname): scanme.nmap.org

  Select scan profile:
    [1] Quick Scan      ports 1–1024
    [2] Common Ports    ports 1–10000
    [3] Full Scan       ports 1–65535
    [4] Web Ports       ports 80–8443
    [5] Custom Range    custom range

  [*] Resolved scanme.nmap.org → 45.33.32.156
  [*] Scanning ports 1–1024 with 100 threads...

  [████████████████████████████████████████] 100.0%

  PORT     SERVICE                   RISK
  ──────── ───────────────────────── ──────────────
  22       SSH                       MEDIUM
  80       HTTP                      MEDIUM

  SECURITY RECOMMENDATIONS:
  (none — no high-risk ports found)

  Scan complete. Stay ethical! 🛡
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.x
- No external libraries needed (uses built-in `socket` and `threading`)

### Installation

1. Clone the repository:
```bash
git clone https://github.com/feliue/port-scanner.git
```

2. Navigate to the project:
```bash
cd port-scanner
```

3. Run the scanner:
```bash
python port_scanner.py
```

---

## 📋 Scan Profiles

| Profile | Port Range | Best For |
|---------|-----------|----------|
| Quick Scan | 1 – 1,024 | Fast overview of common ports |
| Common Ports | 1 – 10,000 | Balanced speed vs coverage |
| Full Scan | 1 – 65,535 | Complete scan of all ports |
| Web Ports | 80 – 8,443 | Web server enumeration |
| Custom Range | User defined | Targeted scanning |

---

## ⚙️ Options

| Option | Default | Description |
|--------|---------|-------------|
| Threads | 100 | Concurrent scanning threads (10–500) |
| Timeout | 500ms | Connection timeout per port |
| Banner Grab | No | Try to grab service banners |

---

## 🛡️ Risk Levels

| Risk | Ports | Reason |
|------|-------|--------|
| 🔴 HIGH | 23, 445, 3389, 4444... | Commonly exploited, should be closed |
| 🟡 MEDIUM | 21, 22, 80, 3306... | Necessary but need hardening |
| 🟢 LOW | All others | Generally safe |

---

## ⚠️ Legal Disclaimer

> **Only scan systems you own or have explicit written permission to test.**
> Unauthorized port scanning may be illegal in your country.
> This tool is for **educational and ethical security purposes only**.

---

## 📁 Project Structure

```
port-scanner/
│
├── port_scanner.py    # Main scanner script
└── README.md          # Documentation
```

---

## 🤝 Contributing

Pull requests are welcome! Ideas for improvements:
- Add UDP scanning
- Export results to JSON/CSV
- Add OS fingerprinting
- Integrate with CVE databases

---

## 📚 What I Learned

- Python `socket` programming and TCP connections
- Multi-threading with `threading.Thread` and locks
- Network protocols and port/service mappings
- Security risk assessment concepts
- Building professional CLI tools

---

## 📜 License

MIT License — free to use and modify.

---

## 👤 Author

**Abdulhakeem Umar Toyin**
Cybersecurity Student
GitHub: [@feliue](https://github.com/feliue)
Email: abdulhakeemumar616@gmail.com
