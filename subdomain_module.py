"""
Subdomain Brute-Force Module
─────────────────────────────
Attempts to resolve a built-in wordlist of 50 common subdomains against the
target domain using concurrent DNS queries for speed.
"""

import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import Fore, Style


# ── Built-in wordlist of 50 common subdomains ────────────────────────────────
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "admin", "dev", "staging", "api", "app", "beta", "blog", "cdn", "cloud",
    "cpanel", "dashboard", "db", "demo", "dns", "docs", "email", "forum",
    "git", "gitlab", "help", "imap", "internal", "jenkins", "jira", "lab",
    "legacy", "login", "m", "media", "monitor", "mx", "portal", "proxy",
    "remote", "secure", "shop", "sso", "status", "store", "test", "vpn",
]


def _resolve_subdomain(subdomain: str, domain: str) -> dict | None:
    """
    Try to resolve a single subdomain. Returns a dict with the
    subdomain name and its IP addresses, or None if unresolvable.
    """
    fqdn = f"{subdomain}.{domain}"
    try:
        answers = dns.resolver.resolve(fqdn, "A", lifetime=3)
        ips = [str(rdata) for rdata in answers]
        return {"subdomain": fqdn, "ips": ips}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return None
    except Exception:
        return None


def run_subdomains(domain: str, wordlist: list = None,
                   max_threads: int = 20) -> dict:
    """
    Brute-force subdomains for the given domain using threading.

    Parameters:
        domain:      Target domain (e.g. "example.com")
        wordlist:    Optional custom wordlist; defaults to COMMON_SUBDOMAINS
        max_threads: Number of concurrent threads (default 20)

    Returns a dict with:
        - found: list of { subdomain, ips }
        - total_checked: int
        - error: None on success
    """
    print(f"{Fore.CYAN}[*] Brute-forcing subdomains for {domain} "
          f"({len(wordlist or COMMON_SUBDOMAINS)} candidates)...{Style.RESET_ALL}")

    words = wordlist or COMMON_SUBDOMAINS
    result = {
        "found": [],
        "total_checked": len(words),
        "error": None,
    }

    try:
        with ThreadPoolExecutor(max_workers=max_threads) as pool:
            futures = {
                pool.submit(_resolve_subdomain, sub, domain): sub
                for sub in words
            }
            for future in as_completed(futures):
                res = future.result()
                if res:
                    result["found"].append(res)
                    print(f"    {Fore.GREEN}[+]{Style.RESET_ALL} {res['subdomain']}"
                          f"  →  {', '.join(res['ips'])}")

        # Sort for consistent output
        result["found"].sort(key=lambda x: x["subdomain"])
        print(f"{Fore.GREEN}[+] Subdomain scan complete: "
              f"{len(result['found'])} found.{Style.RESET_ALL}")

    except Exception as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] Subdomain brute-force failed: {e}{Style.RESET_ALL}")

    return result
