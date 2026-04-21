"""
DNS Enumeration Module
──────────────────────
Queries A, AAAA, MX, NS, TXT, CNAME, and SOA records for a domain
using dnspython. Also checks for the presence of SPF and DMARC records.
"""

import dns.resolver
from colorama import Fore, Style


# Record types to enumerate
RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def _query_record(domain: str, rtype: str) -> list:
    """Safely query a single DNS record type. Returns list of strings."""
    try:
        answers = dns.resolver.resolve(domain, rtype)
        return [str(rdata) for rdata in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:
        return []


def _check_spf(txt_records: list) -> bool:
    """Check if any TXT record contains an SPF policy."""
    return any("v=spf1" in r.lower() for r in txt_records)


def _check_dmarc(domain: str) -> dict:
    """
    Query _dmarc.<domain> TXT record.
    Returns dict with 'exists' bool and 'record' string.
    """
    dmarc_domain = f"_dmarc.{domain}"
    records = _query_record(dmarc_domain, "TXT")
    dmarc_records = [r for r in records if "v=dmarc1" in r.lower()]
    return {
        "exists": len(dmarc_records) > 0,
        "record": dmarc_records[0] if dmarc_records else None,
    }


def run_dns(domain: str) -> dict:
    """
    Enumerate DNS records for the given domain.

    Returns a dict with:
        - records: { "A": [...], "MX": [...], ... }
        - spf_present: bool
        - dmarc: { exists: bool, record: str|None }
        - error: None on success
    """
    print(f"{Fore.CYAN}[*] Enumerating DNS records for {domain}...{Style.RESET_ALL}")
    result = {
        "records": {},
        "spf_present": False,
        "dmarc": {"exists": False, "record": None},
        "error": None,
    }

    try:
        for rtype in RECORD_TYPES:
            records = _query_record(domain, rtype)
            if records:
                result["records"][rtype] = records
                print(f"    {Fore.YELLOW}{rtype:>6}{Style.RESET_ALL}  →  {', '.join(records[:5])}"
                      + (f" (+{len(records)-5} more)" if len(records) > 5 else ""))

        # SPF check (from TXT records)
        txt_records = result["records"].get("TXT", [])
        result["spf_present"] = _check_spf(txt_records)

        # DMARC check
        result["dmarc"] = _check_dmarc(domain)

        status_spf = f"{Fore.GREEN}✓{Style.RESET_ALL}" if result["spf_present"] else f"{Fore.RED}✗{Style.RESET_ALL}"
        status_dmarc = f"{Fore.GREEN}✓{Style.RESET_ALL}" if result["dmarc"]["exists"] else f"{Fore.RED}✗{Style.RESET_ALL}"
        print(f"    SPF: {status_spf}  |  DMARC: {status_dmarc}")
        print(f"{Fore.GREEN}[+] DNS enumeration complete.{Style.RESET_ALL}")

    except Exception as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] DNS enumeration failed: {e}{Style.RESET_ALL}")

    return result
