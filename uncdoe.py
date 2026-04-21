#!/usr/bin/env python3
"""
OSINT Automated Reconnaissance Tool
────────────────────────────────────
Main CLI entry point that orchestrates all recon modules, applies risk
scoring, and generates a PDF threat intelligence report.

Usage:
    python uncdoe.py --target example.com
    python uncdoe.py --target example.com --output report
    python uncdoe.py example.com
"""

import argparse
import os
import sys
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from colorama import Fore, Style, init as colorama_init

# ── Load environment variables from .env file ───────────────────────────────
def _load_env():
    """Load key=value pairs from .env file into os.environ."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.exists(env_path):
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, _, value = line.partition("=")
                    os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_env()

# ── Module imports ───────────────────────────────────────────────────────────
from whois_module import run_whois
from dns_module import run_dns
from subdomain_module import run_subdomains
from vt_module import run_virustotal
from shodan_module import run_shodan
from breach_module import run_breach_check
from scorer import calculate_risk
from report import generate_report


# ── Banner ───────────────────────────────────────────────────────────────────
BANNER = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗               ║
║   ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║               ║
║   ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║               ║
║   ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║               ║
║   ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║               ║
║   ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝               ║
║                                                              ║
║   {Fore.WHITE}UncDoe OSINT Tool{Fore.CYAN}                                      ║
║   {Fore.WHITE}v1.0.0 — Threat Intelligence Made Simple{Fore.CYAN}                   ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""


def parse_args():
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="UncDoe OSINT Tool — "
                    "Aggregate threat intelligence and generate PDF reports.",
        epilog="Example: python uncdoe.py --target example.com --output report",
    )
    parser.add_argument(
        "target_positional",
        nargs="?",
        help="Target domain (positional, e.g. python uncdoe.py example.com)",
    )
    parser.add_argument(
        "-t", "--target",
        type=str,
        help="Target domain to scan (e.g. example.com)",
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Output PDF file name (default: <domain>_UncDoe.pdf)",
    )
    parser.add_argument(
        "--no-shodan",
        action="store_true",
        help="Skip Shodan lookup",
    )
    parser.add_argument(
        "--no-vt",
        action="store_true",
        help="Skip VirusTotal lookup",
    )
    parser.add_argument(
        "--no-breach",
        action="store_true",
        help="Skip breach/email leak check",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=20,
        help="Number of threads for subdomain brute-force (default: 20)",
    )
    parser.add_argument(
        "--no-whois",
        action="store_true",
        help="Skip WHOIS lookup",
    )
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Skip DNS enumeration",
    )
    parser.add_argument(
        "--no-subdomains",
        action="store_true",
        help="Skip subdomain scan",
    )
    
    # If no arguments are provided, return None so we can drop into interactive mode
    if len(sys.argv) == 1:
        return None

    args = parser.parse_args()

    # Resolve target: --target flag takes priority, then positional
    domain = args.target or args.target_positional
    if not domain:
        parser.error("Target domain is required. Usage: python recon.py --target example.com")

    # Strip protocol prefixes if present
    domain = domain.replace("https://", "").replace("http://", "").strip("/")

    # Default output filename
    if not args.output:
        safe_name = domain.replace(".", "_")
        args.output = f"{safe_name}_UncDoe.pdf"
    elif not args.output.endswith("_UncDoe.pdf"):
        if args.output.endswith(".pdf"):
            args.output = args.output[:-4]
        args.output = f"{args.output}_UncDoe.pdf"

    args.target = domain
    return args


def interactive_prompt():
    """Prompt the user interactively if no arguments are passed."""
    class Args:
        pass
    args = Args()
    
    print(f"{Fore.CYAN}Interactive Mode Started{Style.RESET_ALL}\n")
    domain = input(f"{Fore.YELLOW}Enter target domain (e.g. example.com): {Style.RESET_ALL}").strip()
    while not domain:
        domain = input(f"{Fore.YELLOW}Enter target domain: {Style.RESET_ALL}").strip()
    
    args.target = domain.replace("https://", "").replace("http://", "").strip("/")
    
    safe_name = args.target.replace(".", "_")
    args.output = input(f"{Fore.YELLOW}Enter output PDF name [{safe_name}]: {Style.RESET_ALL}").strip()
    if not args.output:
        args.output = f"{safe_name}_UncDoe.pdf"
    elif not args.output.endswith("_UncDoe.pdf"):
        if args.output.endswith(".pdf"):
            args.output = args.output[:-4]
        args.output = f"{args.output}_UncDoe.pdf"
        
    args.threads = 20

    print(f"\n{Fore.WHITE}Select modules to run:{Style.RESET_ALL}")
    run_all = input("Run ALL modules? (WHOIS, DNS, Subdomains, Shodan, VirusTotal, LeakCheck) [Y/n]: ").strip().lower()
    
    if run_all == 'n':
        args.no_whois = input("Run WHOIS? [Y/n]: ").strip().lower() == 'n'
        args.no_dns = input("Run DNS Enumeration? [Y/n]: ").strip().lower() == 'n'
        args.no_subdomains = input("Run Subdomain Brute-Force? [Y/n]: ").strip().lower() == 'n'
        args.no_shodan = input("Run Shodan? [Y/n]: ").strip().lower() == 'n'
        args.no_vt = input("Run VirusTotal? [Y/n]: ").strip().lower() == 'n'
        args.no_breach = input("Run LeakCheck? [Y/n]: ").strip().lower() == 'n'
    else:
        args.no_whois = False
        args.no_dns = False
        args.no_subdomains = False
        args.no_shodan = False
        args.no_vt = False
        args.no_breach = False

    return args


def _run_module(name: str, func, *args, **kwargs):
    """Wrapper to run a module and capture timing."""
    start = time.time()
    result = func(*args, **kwargs)
    elapsed = time.time() - start
    print(f"{Fore.MAGENTA}    ⏱  {name} completed in {elapsed:.1f}s{Style.RESET_ALL}")
    return name, result


def main():
    colorama_init()
    print(BANNER)

    args = parse_args()
    if args is None:
        args = interactive_prompt()
    domain = args.target
    scan_start = time.time()

    print(f"{Fore.WHITE}{'═' * 60}{Style.RESET_ALL}")
    print(f"{Fore.WHITE}  Target:  {Fore.YELLOW}{domain}{Style.RESET_ALL}")
    print(f"{Fore.WHITE}  Output:  {Fore.YELLOW}{args.output}{Style.RESET_ALL}")
    print(f"{Fore.WHITE}  Time:    {Fore.YELLOW}{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}")
    print(f"{Fore.WHITE}{'═' * 60}{Style.RESET_ALL}\n")

    # ── Collect results ──────────────────────────────────────────────────
    results = {}

    # Phase 1: Run independent modules concurrently
    # WHOIS and DNS run first (other modules may depend on resolved IP)
    print(f"{Fore.WHITE}── Phase 1: Core Reconnaissance ──{Style.RESET_ALL}\n")

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = []
        if not getattr(args, "no_whois", False):
            futures.append(pool.submit(_run_module, "whois", run_whois, domain))
        else:
            results["whois"] = {"error": "Skipped by user"}
            print(f"{Fore.YELLOW}[-] WHOIS: Skipped{Style.RESET_ALL}")
            
        if not getattr(args, "no_dns", False):
            futures.append(pool.submit(_run_module, "dns", run_dns, domain))
        else:
            results["dns"] = {"error": "Skipped by user"}
            print(f"{Fore.YELLOW}[-] DNS: Skipped{Style.RESET_ALL}")
            
        if not getattr(args, "no_subdomains", False):
            futures.append(pool.submit(_run_module, "subdomains", run_subdomains, domain, None, args.threads))
        else:
            results["subdomains"] = {"error": "Skipped by user"}
            print(f"{Fore.YELLOW}[-] Subdomains: Skipped{Style.RESET_ALL}")
            
        for future in as_completed(futures):
            name, result = future.result()
            results[name] = result

    # Phase 2: API-dependent modules (run concurrently)
    print(f"\n{Fore.WHITE}── Phase 2: Threat Intelligence ──{Style.RESET_ALL}\n")

    api_futures = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        if not args.no_vt:
            api_futures.append(pool.submit(_run_module, "virustotal", run_virustotal, domain))
        else:
            results["virustotal"] = {"error": "Skipped by user", "malicious_count": 0, "suspicious_count": 0}
            print(f"{Fore.YELLOW}[–] VirusTotal: Skipped{Style.RESET_ALL}")

        if not args.no_shodan:
            api_futures.append(pool.submit(_run_module, "shodan", run_shodan, domain))
        else:
            results["shodan"] = {"error": "Skipped by user", "ports": [], "vulns": []}
            print(f"{Fore.YELLOW}[–] Shodan: Skipped{Style.RESET_ALL}")

        if not args.no_breach:
            api_futures.append(pool.submit(_run_module, "breaches", run_breach_check, domain))
        else:
            results["breaches"] = {"error": "Skipped by user", "breach_count": 0}
            print(f"{Fore.YELLOW}[–] Breach Check: Skipped{Style.RESET_ALL}")

        for future in as_completed(api_futures):
            name, result = future.result()
            results[name] = result

    # ── Risk Scoring ─────────────────────────────────────────────────────
    print(f"\n{Fore.WHITE}── Phase 3: Risk Analysis ──{Style.RESET_ALL}")
    risk = calculate_risk(results)

    # ── PDF Report Generation ────────────────────────────────────────────
    print(f"{Fore.CYAN}[*] Generating PDF report...{Style.RESET_ALL}")
    try:
        output_file = generate_report(domain, results, risk, args.output)
        print(f"{Fore.GREEN}[+] Report saved to: {output_file}{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}[!] Report generation failed: {e}{Style.RESET_ALL}")
        sys.exit(1)

    # ── Summary ──────────────────────────────────────────────────────────
    elapsed = time.time() - scan_start
    print(f"\n{Fore.WHITE}{'═' * 60}{Style.RESET_ALL}")
    print(f"  {Fore.GREEN}✓ Scan complete in {elapsed:.1f}s{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Report: {Fore.YELLOW}{args.output}{Style.RESET_ALL}")
    print(f"{Fore.WHITE}{'═' * 60}{Style.RESET_ALL}\n")


if __name__ == "__main__":
    main()
