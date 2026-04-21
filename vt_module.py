"""
VirusTotal Domain Reputation Module
────────────────────────────────────
Queries the VirusTotal API v3 for domain reputation data including
malicious/suspicious engine counts, categories, and last analysis stats.

Requires a free VirusTotal API key (4 requests/minute limit on free tier).
"""

import os
import requests
from colorama import Fore, Style


VT_API_BASE = "https://www.virustotal.com/api/v3"


def run_virustotal(domain: str) -> dict:
    """
    Query VirusTotal for domain reputation.

    Returns a dict with:
        - malicious_count:  engines that flagged domain as malicious
        - suspicious_count: engines that flagged domain as suspicious
        - harmless_count:   engines that consider domain clean
        - undetected_count: engines with no verdict
        - categories:       dict of { engine: category }
        - reputation_score: VT community reputation score
        - last_analysis:    ISO timestamp of last analysis
        - error:            None on success
    """
    print(f"{Fore.CYAN}[*] Querying VirusTotal for {domain}...{Style.RESET_ALL}")

    result = {
        "malicious_count": 0,
        "suspicious_count": 0,
        "harmless_count": 0,
        "undetected_count": 0,
        "categories": {},
        "reputation_score": 0,
        "last_analysis": None,
        "error": None,
    }

    api_key = os.environ.get("VT_API_KEY", "")
    if not api_key:
        result["error"] = "VT_API_KEY not set in environment"
        print(f"{Fore.YELLOW}[!] VirusTotal skipped: API key not configured.{Style.RESET_ALL}")
        return result

    try:
        headers = {"x-apikey": api_key}
        url = f"{VT_API_BASE}/domains/{domain}"
        resp = requests.get(url, headers=headers, timeout=15)

        if resp.status_code == 401:
            result["error"] = "Invalid VirusTotal API key"
            print(f"{Fore.RED}[!] VirusTotal: Invalid API key.{Style.RESET_ALL}")
            return result

        if resp.status_code == 429:
            result["error"] = "VirusTotal rate limit exceeded"
            print(f"{Fore.YELLOW}[!] VirusTotal: Rate limit hit. Try again later.{Style.RESET_ALL}")
            return result

        if resp.status_code != 200:
            result["error"] = f"VirusTotal returned HTTP {resp.status_code}"
            print(f"{Fore.RED}[!] VirusTotal: HTTP {resp.status_code}{Style.RESET_ALL}")
            return result

        data = resp.json().get("data", {}).get("attributes", {})

        # Last analysis stats
        stats = data.get("last_analysis_stats", {})
        result["malicious_count"] = stats.get("malicious", 0)
        result["suspicious_count"] = stats.get("suspicious", 0)
        result["harmless_count"] = stats.get("harmless", 0)
        result["undetected_count"] = stats.get("undetected", 0)

        # Categories assigned by different engines
        result["categories"] = data.get("categories", {})

        # Community reputation score
        result["reputation_score"] = data.get("reputation", 0)

        # Last analysis date
        last_date = data.get("last_analysis_date")
        if last_date:
            from datetime import datetime
            result["last_analysis"] = datetime.utcfromtimestamp(last_date).isoformat()

        # Terminal output
        mal = result["malicious_count"]
        sus = result["suspicious_count"]
        color = Fore.RED if mal > 0 else (Fore.YELLOW if sus > 0 else Fore.GREEN)
        print(f"    {color}Malicious: {mal}  |  Suspicious: {sus}  |  "
              f"Reputation: {result['reputation_score']}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] VirusTotal lookup complete.{Style.RESET_ALL}")

    except requests.exceptions.Timeout:
        result["error"] = "VirusTotal request timed out"
        print(f"{Fore.RED}[!] VirusTotal: Request timed out.{Style.RESET_ALL}")
    except requests.exceptions.RequestException as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] VirusTotal request failed: {e}{Style.RESET_ALL}")
    except Exception as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] VirusTotal error: {e}{Style.RESET_ALL}")

    return result
