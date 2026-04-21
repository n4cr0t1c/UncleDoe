"""
WHOIS Lookup Module
───────────────────
Fetches domain registration data including registrar, creation/expiry dates,
name servers, and registrant country using the python-whois library.
"""

import whois
from datetime import datetime
from colorama import Fore, Style


def run_whois(domain: str) -> dict:
    """
    Query WHOIS records for the given domain.

    Returns a dict with:
        - registrar, creation_date, expiry_date, updated_date
        - name_servers, registrant_country, registrant_org
        - raw (full WHOIS text)
        - error (None on success)
    """
    print(f"{Fore.CYAN}[*] Running WHOIS lookup for {domain}...{Style.RESET_ALL}")
    result = {
        "registrar": None,
        "creation_date": None,
        "expiry_date": None,
        "updated_date": None,
        "name_servers": [],
        "registrant_country": None,
        "registrant_org": None,
        "dnssec": None,
        "raw": None,
        "error": None,
    }

    try:
        w = whois.whois(domain)

        # Registrar
        result["registrar"] = w.registrar or "N/A"

        # Creation date — may be a list or single value
        if isinstance(w.creation_date, list):
            result["creation_date"] = w.creation_date[0].strftime("%Y-%m-%d") if w.creation_date else None
        elif isinstance(w.creation_date, datetime):
            result["creation_date"] = w.creation_date.strftime("%Y-%m-%d")

        # Expiration date
        if isinstance(w.expiration_date, list):
            result["expiry_date"] = w.expiration_date[0].strftime("%Y-%m-%d") if w.expiration_date else None
        elif isinstance(w.expiration_date, datetime):
            result["expiry_date"] = w.expiration_date.strftime("%Y-%m-%d")

        # Updated date
        if isinstance(w.updated_date, list):
            result["updated_date"] = w.updated_date[0].strftime("%Y-%m-%d") if w.updated_date else None
        elif isinstance(w.updated_date, datetime):
            result["updated_date"] = w.updated_date.strftime("%Y-%m-%d")

        # Name servers — normalize to lowercase sorted list
        if w.name_servers:
            ns = w.name_servers if isinstance(w.name_servers, list) else [w.name_servers]
            result["name_servers"] = sorted(set(s.lower() for s in ns))

        # Registrant details
        result["registrant_country"] = getattr(w, "country", None) or "N/A"
        result["registrant_org"] = getattr(w, "org", None) or "N/A"
        result["dnssec"] = getattr(w, "dnssec", None) or "N/A"

        # Raw WHOIS text (truncated for report use)
        result["raw"] = str(w)[:2000]

        print(f"{Fore.GREEN}[+] WHOIS lookup complete.{Style.RESET_ALL}")

    except Exception as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] WHOIS lookup failed: {e}{Style.RESET_ALL}")

    return result
