"""
==============================================
  Port Scanner
  Author: Abdulhakeem Umar Toyin
  GitHub: github.com/feliue
  Description: A cybersecurity tool that scans
               target hosts for open ports and
               identifies running services
==============================================
"""

import socket
import threading
import sys
import time
from datetime import datetime


# ── COLOUR CODES (terminal colours) ──────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
RESET  = "\033[0m"
BOLD   = "\033[1m"


# ── COMMON PORT → SERVICE MAP ─────────────────────────────────────────────────
SERVICE_MAP = {
    20:   "FTP (Data)",
    21:   "FTP (Control)",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    67:   "DHCP (Server)",
    68:   "DHCP (Client)",
    69:   "TFTP",
    80:   "HTTP",
    110:  "POP3",
    119:  "NNTP",
    123:  "NTP",
    135:  "Microsoft RPC",
    137:  "NetBIOS Name",
    138:  "NetBIOS Datagram",
    139:  "NetBIOS Session",
    143:  "IMAP",
    161:  "SNMP",
    194:  "IRC",
    389:  "LDAP",
    443:  "HTTPS",
    445:  "Microsoft DS / SMB",
    465:  "SMTPS",
    514:  "Syslog",
    587:  "SMTP (Submission)",
    631:  "IPP / CUPS",
    636:  "LDAPS",
    993:  "IMAPS",
    995:  "POP3S",
    1080: "SOCKS Proxy",
    1194: "OpenVPN",
    1433: "Microsoft SQL Server",
    1521: "Oracle DB",
    1723: "PPTP VPN",
    2049: "NFS",
    2082: "cPanel HTTP",
    2083: "cPanel HTTPS",
    2222: "SSH (alternate)",
    3000: "Node.js / Dev Server",
    3306: "MySQL",
    3389: "RDP (Remote Desktop)",
    4444: "Metasploit / RAT",
    5000: "Flask / Dev Server",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    6667: "IRC",
    7070: "RealAudio",
    8000: "HTTP (alternate)",
    8080: "HTTP Proxy / Tomcat",
    8443: "HTTPS (alternate)",
    8888: "Jupyter Notebook",
    9200: "Elasticsearch",
    9418: "Git",
    27017:"MongoDB",
    27018:"MongoDB (shard)",
    50000:"SAP",
}

# ── RISK LEVELS ───────────────────────────────────────────────────────────────
HIGH_RISK = {23, 135, 137, 138, 139, 445, 1433, 3389, 4444, 5900, 6379, 27017, 27018}
MED_RISK  = {21, 22, 25, 53, 80, 110, 143, 389, 3306, 5432, 8080, 9200}

open_ports   = []
lock         = threading.Lock()


# ── BANNER ────────────────────────────────────────────────────────────────────
def banner():
    print(f"""
{CYAN}{BOLD}
  ██████╗  ██████╗ ██████╗ ████████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║
  ██████╔╝██║   ██║██████╔╝   ██║       ███████╗██║     ███████║██╔██╗ ██║
  ██╔═══╝ ██║   ██║██╔══██╗   ██║       ╚════██║██║     ██╔══██║██║╚██╗██║
  ██║     ╚██████╔╝██║  ██║   ██║       ███████║╚██████╗██║  ██║██║ ╚████║
  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{RESET}
{WHITE}  Author : {GREEN}Abdulhakeem Umar Toyin{RESET}
{WHITE}  GitHub : {CYAN}github.com/feliue{RESET}
{WHITE}  Tool   : {YELLOW}Network Port Scanner v1.0{RESET}
  {'─'*65}
""")


# ── RESOLVE HOST ──────────────────────────────────────────────────────────────
def resolve_target(target):
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"\n  {RED}[ERROR]{RESET} Could not resolve host: {target}")
        sys.exit(1)


# ── SCAN A SINGLE PORT ────────────────────────────────────────────────────────
def scan_port(ip, port, timeout):
    """Attempt to connect to a port. Record if open."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()
        if result == 0:
            with lock:
                service = SERVICE_MAP.get(port, "Unknown Service")
                open_ports.append((port, service))
    except Exception:
        pass


# ── GRAB BANNER FROM PORT ─────────────────────────────────────────────────────
def grab_banner(ip, port):
    """Try to grab a service banner for extra info."""
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect((ip, port))
        banner_data = s.recv(1024).decode(errors='ignore').strip()
        s.close()
        if banner_data:
            return banner_data[:60]
    except Exception:
        pass
    return None


# ── RISK RATING ───────────────────────────────────────────────────────────────
def get_risk(port):
    if port in HIGH_RISK:
        return f"{RED}HIGH RISK{RESET}"
    elif port in MED_RISK:
        return f"{YELLOW}MEDIUM{RESET}"
    else:
        return f"{GREEN}LOW{RESET}"


# ── PRINT RESULTS ─────────────────────────────────────────────────────────────
def print_results(ip, target, start_port, end_port, start_time, grab_banners):
    duration = time.time() - start_time
    total_ports = end_port - start_port + 1

    print(f"\n  {'─'*65}")
    print(f"\n  {BOLD}{WHITE}SCAN RESULTS{RESET}")
    print(f"  {WHITE}Target   :{RESET} {CYAN}{target}{RESET}  ({ip})")
    print(f"  {WHITE}Port Range:{RESET} {start_port} – {end_port}  ({total_ports:,} ports scanned)")
    print(f"  {WHITE}Duration :{RESET} {duration:.2f} seconds")
    print(f"  {WHITE}Timestamp:{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"\n  {'─'*65}\n")

    if not open_ports:
        print(f"  {YELLOW}No open ports found in range {start_port}–{end_port}.{RESET}\n")
        return

    open_ports.sort()
    print(f"  {GREEN}{BOLD}Found {len(open_ports)} open port(s):{RESET}\n")
    print(f"  {'PORT':<8} {'SERVICE':<25} {'RISK':<14} {'BANNER'}")
    print(f"  {'─'*8} {'─'*25} {'─'*14} {'─'*30}")

    for port, service in open_ports:
        risk    = get_risk(port)
        banner  = grab_banner(ip, port) if grab_banners else ""
        banner  = f"  {CYAN}{banner}{RESET}" if banner else ""
        print(f"  {GREEN}{port:<8}{RESET} {WHITE}{service:<25}{RESET} {risk:<22}{banner}")

    # Security recommendations
    print(f"\n  {'─'*65}")
    print(f"\n  {YELLOW}{BOLD}SECURITY RECOMMENDATIONS:{RESET}")
    for port, service in open_ports:
        if port in HIGH_RISK:
            rec = get_recommendation(port)
            print(f"  {RED}⚠{RESET}  Port {port} ({service}): {rec}")

    print()


# ── RECOMMENDATIONS ───────────────────────────────────────────────────────────
def get_recommendation(port):
    recs = {
        23:    "Telnet is unencrypted — replace with SSH immediately.",
        135:   "Microsoft RPC — restrict with firewall if not needed.",
        137:   "NetBIOS — disable if not on a Windows LAN.",
        138:   "NetBIOS Datagram — consider disabling.",
        139:   "NetBIOS Session — disable if SMB not required.",
        445:   "SMB port — patch against EternalBlue / WannaCry vulns.",
        1433:  "SQL Server — never expose to internet, use firewall.",
        3389:  "RDP — use VPN, enable NLA, set strong passwords.",
        4444:  "Common backdoor/RAT port — investigate immediately!",
        5900:  "VNC — use strong password and restrict access.",
        6379:  "Redis — bind to localhost only, set password.",
        27017: "MongoDB — restrict access, enable authentication.",
        27018: "MongoDB shard — secure with firewall.",
    }
    return recs.get(port, "Review if this service is necessary.")


# ── PROGRESS BAR ──────────────────────────────────────────────────────────────
def progress_bar(current, total, width=40):
    filled = int(width * current / total)
    bar    = "█" * filled + "░" * (width - filled)
    pct    = current / total * 100
    print(f"\r  {CYAN}[{bar}]{RESET} {pct:5.1f}%  Scanning port {current}...", end="", flush=True)


# ── MAIN SCANNER ──────────────────────────────────────────────────────────────
def run_scan(target, start_port, end_port, threads, timeout, grab_banners):
    ip         = resolve_target(target)
    start_time = time.time()
    total      = end_port - start_port + 1

    print(f"\n  {GREEN}[*]{RESET} Resolved {CYAN}{target}{RESET} → {WHITE}{ip}{RESET}")
    print(f"  {GREEN}[*]{RESET} Scanning ports {start_port}–{end_port} with {threads} threads...\n")

    port_list  = list(range(start_port, end_port + 1))
    done       = [0]

    def worker(port):
        scan_port(ip, port, timeout)
        done[0] += 1
        progress_bar(done[0], total)

    thread_pool = []
    for port in port_list:
        t = threading.Thread(target=worker, args=(port,))
        thread_pool.append(t)
        t.start()
        # Throttle: max N threads active at once
        while threading.active_count() > threads:
            time.sleep(0.001)

    for t in thread_pool:
        t.join()

    print()  # newline after progress bar
    print_results(ip, target, start_port, end_port, start_time, grab_banners)


# ── INPUT HELPERS ─────────────────────────────────────────────────────────────
def get_int(prompt, default, min_val, max_val):
    while True:
        try:
            val_str = input(prompt).strip()
            val     = int(val_str) if val_str else default
            if min_val <= val <= max_val:
                return val
            print(f"  {YELLOW}Please enter a number between {min_val} and {max_val}.{RESET}")
        except ValueError:
            print(f"  {YELLOW}Invalid input. Please enter a number.{RESET}")


def get_yes_no(prompt, default="n"):
    val = input(prompt).strip().lower()
    return val in ("y", "yes")


# ── PRESET PROFILES ───────────────────────────────────────────────────────────
PROFILES = {
    "1": ("Quick Scan",    1,     1024),
    "2": ("Common Ports",  1,     10000),
    "3": ("Full Scan",     1,     65535),
    "4": ("Web Ports",     80,    8443),
    "5": ("Custom Range",  None,  None),
}


# ── ENTRY POINT ───────────────────────────────────────────────────────────────
def main():
    banner()

    # Target
    target = input(f"  {CYAN}Enter target (IP or hostname):{RESET} ").strip()
    if not target:
        print(f"  {RED}No target provided. Exiting.{RESET}")
        sys.exit(1)

    # Scan profile
    print(f"\n  {YELLOW}Select scan profile:{RESET}")
    for key, (name, s, e) in PROFILES.items():
        range_str = f"ports {s}–{e}" if s else "custom range"
        print(f"    {WHITE}[{key}]{RESET} {name:<15}  {CYAN}{range_str}{RESET}")

    choice = input(f"\n  {CYAN}Choose profile [1–5] (default: 1):{RESET} ").strip() or "1"
    if choice not in PROFILES:
        choice = "1"

    profile_name, start_port, end_port = PROFILES[choice]

    if choice == "5":
        start_port = get_int(f"  {CYAN}Start port (1–65535, default 1):{RESET} ",    1,     1, 65535)
        end_port   = get_int(f"  {CYAN}End port   (1–65535, default 1024):{RESET} ", 1024, 1, 65535)
        if start_port > end_port:
            start_port, end_port = end_port, start_port

    # Advanced options
    print(f"\n  {YELLOW}Advanced options:{RESET}")
    threads      = get_int(f"  {CYAN}Threads (10–500, default 100):{RESET} ",  100, 10, 500)
    timeout      = get_int(f"  {CYAN}Timeout ms (100–3000, default 500):{RESET} ", 500, 100, 3000) / 1000
    grab_banners = get_yes_no(f"  {CYAN}Grab service banners? (y/n, default n):{RESET} ")

    print(f"\n  {GREEN}[+]{RESET} Starting {WHITE}{profile_name}{RESET} on {CYAN}{target}{RESET}...")
    print(f"  {YELLOW}[!]{RESET} Only scan systems you own or have written permission to test.\n")

    try:
        run_scan(target, start_port, end_port, threads, timeout, grab_banners)
    except KeyboardInterrupt:
        print(f"\n\n  {YELLOW}[!]{RESET} Scan interrupted by user.")
        if open_ports:
            print(f"  {GREEN}[+]{RESET} {len(open_ports)} open port(s) found so far:")
            for port, service in sorted(open_ports):
                print(f"      {GREEN}{port}{RESET} — {service}")
        sys.exit(0)

    print(f"  {GREEN}Scan complete. Stay ethical! 🛡{RESET}\n")


if __name__ == "__main__":
    main()
