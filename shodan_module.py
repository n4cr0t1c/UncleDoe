"""
Shodan Open Ports Module
────────────────────────
Resolves the target domain to an IP address and queries the Shodan API
for open ports, running services, hostnames, and OS information.

Requires a free Shodan API key.
"""

import os
import socket
import requests
from colorama import Fore, Style


SHODAN_API_BASE = "https://api.shodan.io"


def _resolve_ip(domain: str) -> str | None:
    """Resolve domain to its primary IPv4 address."""
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None


def run_shodan(domain: str) -> dict:
    """
    Query Shodan for open ports and services on the target domain's IP.

    Returns a dict with:
        - ip:        resolved IP address
        - ports:     list of open port numbers
        - services:  list of { port, protocol, product, version, banner_snippet }
        - os:        detected operating system
        - hostnames: list of hostnames associated with the IP
        - vulns:     list of CVE IDs (if available on Shodan plan)
        - isp:       ISP / hosting provider
        - org:       organization name
        - error:     None on success
    """
    print(f"{Fore.CYAN}[*] Querying Shodan for {domain}...{Style.RESET_ALL}")

    result = {
        "ip": None,
        "ports": [],
        "services": [],
        "os": None,
        "hostnames": [],
        "vulns": [],
        "isp": None,
        "org": None,
        "error": None,
    }

    api_key = os.environ.get("SHODAN_API_KEY", "")
    if not api_key:
        result["error"] = "SHODAN_API_KEY not set in environment"
        print(f"{Fore.YELLOW}[!] Shodan skipped: API key not configured.{Style.RESET_ALL}")
        return result

    # Resolve domain → IP
    ip = _resolve_ip(domain)
    if not ip:
        result["error"] = f"Could not resolve {domain} to an IP address"
        print(f"{Fore.RED}[!] Shodan: DNS resolution failed for {domain}{Style.RESET_ALL}")
        return result

    result["ip"] = ip
    print(f"    Resolved {domain} → {ip}")

    try:
        url = f"{SHODAN_API_BASE}/shodan/host/{ip}"
        params = {"key": api_key}
        resp = requests.get(url, params=params, timeout=15)

        if resp.status_code == 401:
            result["error"] = "Invalid Shodan API key"
            print(f"{Fore.RED}[!] Shodan: Invalid API key.{Style.RESET_ALL}")
            return result

        if resp.status_code == 404:
            result["error"] = "No Shodan data available for this host"
            print(f"{Fore.YELLOW}[!] Shodan: No data for {ip}.{Style.RESET_ALL}")
            return result

        if resp.status_code == 429:
            result["error"] = "Shodan rate limit exceeded"
            print(f"{Fore.YELLOW}[!] Shodan: Rate limit hit.{Style.RESET_ALL}")
            return result

        if resp.status_code != 200:
            result["error"] = f"Shodan returned HTTP {resp.status_code}"
            print(f"{Fore.RED}[!] Shodan: HTTP {resp.status_code}{Style.RESET_ALL}")
            return result

        data = resp.json()

        # Basic host info
        result["ports"] = data.get("ports", [])
        result["os"] = data.get("os")
        result["hostnames"] = data.get("hostnames", [])
        result["vulns"] = data.get("vulns", [])
        result["isp"] = data.get("isp")
        result["org"] = data.get("org")

        # Parse individual service banners
        for svc in data.get("data", []):
            service_info = {
                "port": svc.get("port"),
                "protocol": svc.get("transport", "tcp"),
                "product": svc.get("product", "unknown"),
                "version": svc.get("version", ""),
                "banner_snippet": (svc.get("data", "")[:200]).strip(),
            }
            result["services"].append(service_info)

        # Terminal output
        port_str = ", ".join(str(p) for p in sorted(result["ports"]))
        print(f"    {Fore.YELLOW}Open ports:{Style.RESET_ALL} {port_str or 'none detected'}")
        if result["vulns"]:
            print(f"    {Fore.RED}Known CVEs:{Style.RESET_ALL} {', '.join(result['vulns'][:5])}")
        print(f"{Fore.GREEN}[+] Shodan lookup complete.{Style.RESET_ALL}")

    except requests.exceptions.Timeout:
        result["error"] = "Shodan request timed out"
        print(f"{Fore.RED}[!] Shodan: Request timed out.{Style.RESET_ALL}")
    except requests.exceptions.RequestException as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] Shodan request failed: {e}{Style.RESET_ALL}")
    except Exception as e:
        result["error"] = str(e)
        print(f"{Fore.RED}[!] Shodan error: {e}{Style.RESET_ALL}")

    return result
