# automated-advanced-nmap-scanner

#!/usr/bin/env python3
import nmap, sys, json, os, datetime, socket
from fpdf import FPDF

# Configuration and Setup [cite: 41, 43-53]
TARGET = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.0/24"
OUTDIR = sys.argv[2] if len(sys.argv) > 2 else "scan_results"
STAMP = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
SCAN_DIR = os.path.join(OUTDIR, f"scan_{STAMP}")
results = {}

os.makedirs(OUTDIR, exist_ok=True)
nm = nmap.PortScanner()

def resolve(target):
    try:
        ip = socket.gethostbyname(target)
        print(f" [*] Resolved {target} -> {ip}")
        return ip
    except Exception as e:
        print(f"[!] Cannot resolve {target}: {e}")
        sys.exit(1)

# SCAN 1: HOST STATUS [cite: 63-71]
def scan_host_status(target):
    print("\n[1/8] Host Status (ping sweep) ...")
    nm.scan(hosts=target, arguments="-sn -PE -PP -PM --host-timeout 5s")
    up = [h for h in nm.all_hosts() if nm[h].state() == "up"]
    down = [h for h in nm.all_hosts() if nm[h].state() != "up"]
    results["host_status"] = {"up": up, "down": down}
    print(f" UP={len(up)} DOWN={len(down)}")

# SCAN 3: FULL PORT SCAN [cite: 79-94]
def scan_ports(target):
    print("\n[3/8] Full Port Scan (TCP 1-65535) ...")
    nm.scan(hosts=target, arguments="-p- -T4 --open --reason")
    info = {}
    for h in nm.all_hosts():
        ports = {}
        for proto in nm[h].all_protocols():
            for p in nm[h][proto]:
                d = nm[h][proto][p]
                ports[p] = {"state": d["state"], "reason": d["reason"], "proto": proto}
        info[h] = ports
    results["port_scan"] = info

# SCAN 4: SYN STEALTH SCAN [cite: 95-113]
def scan_syn_stealth(target):
    print("\n[4/8] SYN Stealth Scan ...")
    nm.scan(hosts=target, arguments="-sS -p 1-10000 -T2 --open --reason")
    info = {}
    for h in nm.all_hosts():
        open_ports = []
        for proto in nm[h].all_protocols():
            for p, d in nm[h][proto].items():
                if d["state"] == "open":
                    open_ports.append({"port": p, "reason": d["reason"]})
        info[h] = open_ports
    results["syn_stealth"] = info

# SCAN 7: AGGRESSIVE SCAN [cite: 121-137]
def scan_aggressive(target):
    print("\n[7/8] Aggressive Scan (-A) ...")
    nm.scan(hosts=target, arguments="-A -T4 -p-")
    info = {}
    for h in nm.all_hosts():
        info[h] = {
            "osmatch": nm[h].get("osmatch", [])[:2],
            "hostscript": nm[h].get("hostscript", []),
            "open_tcp": {p: nm[h]["tcp"][p] for p in nm[h].get("tcp", {}) if nm[h]["tcp"][p]["state"] == "open"}
        }
    results["aggressive"] = info

# SCAN 8: NSE VULNERABILITY SCRIPTS [cite: 138-153]
def scan_nse_vulns(target):
    print("\n[8/8] NSE Vulnerability Scripts ...")
    ports = "21,22,23,25,80,443,445,3306,3389,8080"
    nm.scan(hosts=target, arguments=f"--script vuln -T4 -p {ports}")
    info = {}
    for h in nm.all_hosts():
        vulns = []
        for proto in nm[h].all_protocols():
            for p in nm[h][proto]:
                scripts = nm[h][proto][p].get("script", {})
                for name, out in scripts.items():
                    if "VULNERABLE" in out.upper() or "CVE" in out.upper():
                        vulns.append({"port": p, "script": name, "output": out[:300]})
        info[h] = vulns
    results["nse_vulns"] = info

# Main execution block [cite: 154]
if __name__ == "__main__":
    target_ip = resolve(TARGET)
    
    # Executing the automated workflow
    scan_host_status(target_ip)
    scan_ports(target_ip)
    scan_syn_stealth(target_ip)
    scan_aggressive(target_ip)
    scan_nse_vulns(target_ip)
    
    # Save results to JSON [cite: 26, 309]
    with open(f"{SCAN_DIR}_results.json", "w") as f:
        json.dump(results, f, indent=4)
    print(f"\n[+] Scan Complete. Results saved to {SCAN_DIR}_results.json")
