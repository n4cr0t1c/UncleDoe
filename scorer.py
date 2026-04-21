"""
Risk Scoring Engine
───────────────────
Custom 7-factor weighted scoring algorithm that evaluates findings from all
reconnaissance modules and produces a normalized risk score (0–100) with
a severity label: Low / Medium / High / Critical.

Scoring Factors:
  1. Dangerous open ports (FTP/21, Telnet/23, RDP/3389, SMB/445)
  2. VirusTotal malicious/suspicious flags
  3. Subdomain exposure (>10 subdomains)
  4. Missing SPF record
  5. Missing DMARC record
  6. Email breach hits
  7. Known CVE vulnerabilities (Shodan)
"""

from colorama import Fore, Style


# ── Risk weight configuration ────────────────────────────────────────────────
DANGEROUS_PORTS = {
    21:   {"name": "FTP",    "points": 15},
    23:   {"name": "Telnet", "points": 20},
    445:  {"name": "SMB",    "points": 15},
    3389: {"name": "RDP",    "points": 20},
    3306: {"name": "MySQL",  "points": 10},
    5432: {"name": "Postgres","points": 10},
    6379: {"name": "Redis",  "points": 15},
    27017:{"name": "MongoDB","points": 15},
    8080: {"name": "HTTP-Alt","points": 5},
    8443: {"name": "HTTPS-Alt","points": 5},
}

VT_MALICIOUS_POINTS = 30       # VirusTotal flagged by 1+ malicious engines
VT_SUSPICIOUS_POINTS = 15      # VirusTotal flagged by 1+ suspicious engines
BREACH_POINTS = 25             # Domain found in breach data
NO_SPF_POINTS = 10             # Missing SPF record
NO_DMARC_POINTS = 10           # Missing DMARC record
SUBDOMAIN_THRESHOLD = 10       # Number of subdomains considered "high exposure"
SUBDOMAIN_EXCESS_POINTS = 10   # Points if subdomain count > threshold
CVE_POINTS_EACH = 5            # Points per known CVE (up to 20)
CVE_POINTS_CAP = 20            # Maximum CVE-based points

# Severity thresholds (out of 100)
SEVERITY_THRESHOLDS = {
    "Low":      (0, 25),
    "Medium":   (26, 50),
    "High":     (51, 75),
    "Critical": (76, 100),
}


def _label_for_score(score: int) -> str:
    """Map a numeric score to a severity label."""
    for label, (lo, hi) in SEVERITY_THRESHOLDS.items():
        if lo <= score <= hi:
            return label
    return "Critical"


def _color_for_label(label: str) -> str:
    """Return a colorama color for the severity label."""
    return {
        "Low": Fore.GREEN,
        "Medium": Fore.YELLOW,
        "High": Fore.RED,
        "Critical": Fore.MAGENTA,
    }.get(label, Fore.WHITE)


def calculate_risk(results: dict) -> dict:
    """
    Analyze all recon results and compute a weighted risk score.

    Parameters:
        results: dict with keys 'whois', 'dns', 'subdomains', 'virustotal',
                 'shodan', 'breaches'

    Returns a dict with:
        - score:        normalized int 0–100
        - label:        "Low" | "Medium" | "High" | "Critical"
        - breakdown:    list of { factor, points, detail } explaining each deduction
        - max_possible: theoretical maximum score
    """
    print(f"\n{Fore.CYAN}[*] Calculating risk score...{Style.RESET_ALL}")

    breakdown = []
    raw_score = 0

    # ── Factor 1: Dangerous open ports ───────────────────────────────────
    shodan = results.get("shodan", {})
    open_ports = shodan.get("ports", [])
    for port in open_ports:
        if port in DANGEROUS_PORTS:
            info = DANGEROUS_PORTS[port]
            breakdown.append({
                "factor": f"Dangerous port: {info['name']} ({port})",
                "points": info["points"],
                "detail": f"Port {port} ({info['name']}) is open and considered high-risk.",
            })
            raw_score += info["points"]

    # ── Factor 2: VirusTotal flags ───────────────────────────────────────
    vt = results.get("virustotal", {})
    if vt.get("malicious_count", 0) > 0:
        breakdown.append({
            "factor": "VirusTotal: Malicious flags",
            "points": VT_MALICIOUS_POINTS,
            "detail": f"{vt['malicious_count']} engine(s) flagged domain as malicious.",
        })
        raw_score += VT_MALICIOUS_POINTS
    if vt.get("suspicious_count", 0) > 0:
        breakdown.append({
            "factor": "VirusTotal: Suspicious flags",
            "points": VT_SUSPICIOUS_POINTS,
            "detail": f"{vt['suspicious_count']} engine(s) flagged domain as suspicious.",
        })
        raw_score += VT_SUSPICIOUS_POINTS

    # ── Factor 3: Subdomain exposure ─────────────────────────────────────
    subs = results.get("subdomains", {})
    sub_count = len(subs.get("found", []))
    if sub_count > SUBDOMAIN_THRESHOLD:
        breakdown.append({
            "factor": "High subdomain exposure",
            "points": SUBDOMAIN_EXCESS_POINTS,
            "detail": f"{sub_count} subdomains found (threshold: {SUBDOMAIN_THRESHOLD}).",
        })
        raw_score += SUBDOMAIN_EXCESS_POINTS

    # ── Factor 4: Missing SPF ────────────────────────────────────────────
    dns_data = results.get("dns", {})
    if not dns_data.get("spf_present", True):
        breakdown.append({
            "factor": "Missing SPF record",
            "points": NO_SPF_POINTS,
            "detail": "No SPF record found. Domain is vulnerable to email spoofing.",
        })
        raw_score += NO_SPF_POINTS

    # ── Factor 5: Missing DMARC ──────────────────────────────────────────
    dmarc = dns_data.get("dmarc", {})
    if not dmarc.get("exists", True):
        breakdown.append({
            "factor": "Missing DMARC record",
            "points": NO_DMARC_POINTS,
            "detail": "No DMARC record found. Email authentication is incomplete.",
        })
        raw_score += NO_DMARC_POINTS

    # ── Factor 6: Breach data ────────────────────────────────────────────
    breaches = results.get("breaches", {})
    if breaches.get("breach_count", 0) > 0:
        breakdown.append({
            "factor": "Domain found in breach data",
            "points": BREACH_POINTS,
            "detail": f"{breaches['breach_count']} breach(es): {', '.join(breaches.get('breaches', [])[:5])}",
        })
        raw_score += BREACH_POINTS

    # ── Factor 7: Known CVEs ────────────────────────────────────────────
    vulns = shodan.get("vulns", [])
    if vulns:
        cve_points = min(len(vulns) * CVE_POINTS_EACH, CVE_POINTS_CAP)
        breakdown.append({
            "factor": "Known CVE vulnerabilities",
            "points": cve_points,
            "detail": f"{len(vulns)} CVE(s) found: {', '.join(vulns[:5])}",
        })
        raw_score += cve_points

    # ── Normalize to 0–100 ───────────────────────────────────────────────
    # Max theoretical: all dangerous ports + VT flags + subdomain + SPF + DMARC
    #                 + breach + CVE cap
    max_possible = (sum(p["points"] for p in DANGEROUS_PORTS.values())
                    + VT_MALICIOUS_POINTS + VT_SUSPICIOUS_POINTS
                    + SUBDOMAIN_EXCESS_POINTS + NO_SPF_POINTS + NO_DMARC_POINTS
                    + BREACH_POINTS + CVE_POINTS_CAP)

    normalized = min(int((raw_score / max_possible) * 100), 100) if max_possible > 0 else 0
    label = _label_for_score(normalized)
    color = _color_for_label(label)

    # ── Terminal output ──────────────────────────────────────────────────
    print(f"\n{'─' * 50}")
    print(f"  {Fore.WHITE}RISK SCORE:{Style.RESET_ALL}  {color}{normalized}/100 — {label}{Style.RESET_ALL}")
    print(f"{'─' * 50}")
    if breakdown:
        for item in breakdown:
            print(f"    {Fore.YELLOW}+{item['points']:>3}{Style.RESET_ALL}  {item['factor']}")
    else:
        print(f"    {Fore.GREEN}No risk factors detected.{Style.RESET_ALL}")
    print(f"{'─' * 50}\n")

    return {
        "score": normalized,
        "raw_score": raw_score,
        "label": label,
        "breakdown": breakdown,
        "max_possible": max_possible,
    }
