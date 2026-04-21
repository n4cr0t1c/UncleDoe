"""
Breach / Email Leak Check Module
─────────────────────────────────
Checks for known breaches associated with a domain using the
LeakCheck Public API (https://leakcheck.io).

Powered by LeakCheck.
"""

import requests
from colorama import Fore, Style


LEAKCHECK_API_BASE = "https://leakcheck.io/api/public"


def run_breach_check(domain: str) -> dict:
    """
    Check for breached data associated with the target domain.

    Returns a dict with:
        - breaches:       list of breach names that affected the domain
        - breach_count:   total number of breaches found
        - breach_details: list of { name, date, pwn_count, data_classes }
        - error:          None on success
    """
    print(f"{Fore.CYAN}[*] Checking breach data for {domain} (Powered by LeakCheck)...{Style.RESET_ALL}")

    result = {
        "breaches": [],
        "breach_count": 0,
        "breach_details": [],
        "error": None,
    }

    try:
        url = LEAKCHECK_API_BASE
        # We search for the domain or generic admin email to get hits
        # LeakCheck public API accepts emails, usernames, or domains
        params = {"check": domain}
        headers = {"user-agent": "OSINT-Recon-Tool/1.0"}
        
        resp = requests.get(url, params=params, headers=headers, timeout=15)

        if resp.status_code != 200:
            result["error"] = f"LeakCheck returned HTTP {resp.status_code}"
            print(f"{Fore.RED}[!] LeakCheck: HTTP {resp.status_code}{Style.RESET_ALL}")
            return result

        data = resp.json()
        
        if not data.get("success"):
            print(f"    {Fore.GREEN}No breaches found for {domain}.{Style.RESET_ALL}")
            return result

        sources = data.get("sources", [])
        for src in sources:
            name = src.get("name", "Unknown")
            # Avoid duplicates if LeakCheck returns multiple hits for the same source
            if name not in result["breaches"]:
                result["breaches"].append(name)
                result["breach_details"].append({
                    "name": name,
                    "date": src.get("date", "Unknown"),
                    "pwn_count": data.get("found", 0), # public API gives aggregate found count
                    "data_classes": data.get("fields", []),
                })

        result["breach_count"] = len(result["breaches"])
        color = Fore.RED if result["breach_count"] > 0 else Fore.GREEN
        print(f"    {color}Breaches found: {result['breach_count']}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] Breach check complete.{Style.RESET_ALL}")

    except requests.exceptions.RequestException as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] Breach check failed: {e}{Style.RESET_ALL}")
    except Exception as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] Breach check error: {e}{Style.RESET_ALL}")

    return result
