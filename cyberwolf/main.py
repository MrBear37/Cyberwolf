from urllib.parse import urlsplit

from rich.console import Console
from rich.panel import Panel

from cyberwolf.modules.web_scanner import scan_website
from cyberwolf.modules.network_scanner import scan_ports
from cyberwolf.modules.service_detector import identify_open_port_services
from cyberwolf.modules.web_vulnerability_scanner import scan_web_vulnerabilities
from cyberwolf.modules.dns_intelligence import scan_domain
from cyberwolf.modules.ip_intelligence import scan_ip
from cyberwolf.modules.ssl_tls_intelligence import scan_tls
from cyberwolf.modules.email_security_intelligence import scan_email_security

from cyberwolf.core.target_validator import validate_target
from cyberwolf.core.report_engine import calculate_risk, save_report
from cyberwolf.core.unified_analysis import run_unified_analysis
from cyberwolf.core.html_report import generate_latest_html_report

console = Console()


def banner():
    console.print(
        Panel(
            "[bold cyan]CYBERWOLF[/bold cyan]\n"
            "Cybersecurity Analysis Platform\n"
            "Version 1.3.0",
            border_style="cyan"
        )
    )


def web_scanner_menu():
    url = input("\nTarget URL: ").strip()
    console.print("\n[cyan]Scanning...[/cyan]")

    result = scan_website(url)

    if result is None:
        return

    risk = calculate_risk(result)

    console.print("\n[bold]SCAN RESULTS[/bold]")
    console.print(f"URL: {result['url']}")
    console.print(f"HTTP Status: {result['status_code']}")
    console.print(f"Risk Score: {risk['score']}/100")
    console.print(f"Risk Level: {risk['level']}")

    for header in result["missing_headers"]:
        console.print(f"[red][-] {header}[/red]")

    filename, _ = save_report(result)
    console.print(f"\n[green]Report saved: {filename}[/green]")


def network_scanner_menu():
    target = input("\nAuthorized Target Domain: ").strip()

    console.print(
        "\n[yellow]TCP connect scan: common ports only.[/yellow]"
    )
    console.print(
        "[yellow]Run this only against systems you are authorized to test.[/yellow]"
    )
    console.print("\n[cyan]Scanning...[/cyan]")

    try:
        validated = validate_target(target)

        result = scan_ports(
            target,
            validated_target=validated,
        )

        service_summary = identify_open_port_services(
            result.get("open_ports", []),
            domain=validated["domain"],
            validated_target=validated,
        )
        result["service_detection"] = service_summary
    except Exception as error:
        console.print(f"\n[red]Scan failed: {error}[/red]")
        return

    console.print("\n[bold]NETWORK SCAN RESULTS[/bold]")
    console.print(f"Target: {result['target']}")
    console.print(f"Scan type: {result['scan_type']}")
    console.print(f"Ports attempted: {result['ports_attempted']}")
    console.print(f"Open ports: {result['open_port_count']}")

    if result["open_ports"]:
        for item in result["open_ports"]:
            console.print(
                f"[green][OPEN] TCP/{item['port']} "
                f"- {item['service']} "
                f"- {item['address']}[/green]"
            )
            console.print(
                f"    [cyan]Detected service:[/cyan] "
                f"{item.get('detected_service', 'UNKNOWN')}"
            )
            console.print(
                f"    [cyan]Product:[/cyan] "
                f"{item.get('detected_product', 'UNKNOWN')}"
            )
            console.print(
                f"    [cyan]Version:[/cyan] "
                f"{item.get('detected_version', 'UNKNOWN')} "
                f"[dim](banner-based)[/dim]"
            )
            console.print(
                f"    [dim]Banner status: "
                f"{item.get('banner_status', 'NOT_CHECKED')}[/dim]"
            )
    else:
        console.print("[yellow]No open ports detected.[/yellow]")

    console.print(
        "\n[dim]A port not reported as open may be closed, filtered "
        "or unreachable; this scan does not distinguish those states.[/dim]"
    )


def web_vulnerability_menu():
    url = input("\nAuthorized Target URL (with parameters): ").strip()

    console.print(
        "\n[yellow]Only scan web applications you own or have permission to test.[/yellow]"
    )

    try:
        parsed = urlsplit(url)

        if not parsed.hostname:
            raise ValueError("A valid URL with a hostname is required.")

        validated = validate_target(parsed.hostname)

        console.print("\n[cyan]Running preliminary vulnerability checks...[/cyan]")

        result = scan_web_vulnerabilities(
            url,
            validated_target=validated
        )

    except Exception as error:
        console.print(f"\n[red]Scan failed: {error}[/red]")
        return

    console.print("\n[bold]WEB VULNERABILITY SCAN RESULTS[/bold]")
    console.print(f"Target: {url}")
    console.print(f"Status: {result.get('status', 'UNKNOWN')}")
    console.print(f"Parameters tested: {result.get('parameters_tested', 0)}")
    console.print(f"Requests sent: {result.get('requests_sent', 0)}")

    checks = result.get("checks", {})

    if not checks:
        console.print(
            "[yellow]No query parameters were available for testing.[/yellow]"
        )
        return

    for check_name, items in checks.items():
        console.print(f"\n[bold cyan]{check_name}[/bold cyan]")

        if not isinstance(items, list):
            continue

        for item in items:
            if not isinstance(item, dict):
                continue

            status = item.get("status", "UNKNOWN")
            parameter = item.get("parameter", "unknown")

            if status == "POTENTIAL":
                color = "yellow"
            elif status == "NOT_DETECTED":
                color = "green"
            else:
                color = "white"

            console.print(
                f"[{color}]{status} - Parameter: {parameter}[/{color}]"
            )

            evidence = item.get("evidence")
            if evidence:
                console.print(f"  Evidence: {evidence}")

            signatures = item.get("matched_signatures")
            if signatures:
                console.print(f"  Signatures: {', '.join(signatures)}")

    console.print(
        "\n[dim]POTENTIAL means an indicator was observed, not a confirmed "
        "vulnerability. Manual verification is required.[/dim]"
    )


def main():
    banner()

    while True:
        console.print("\n[bold cyan]MAIN MENU[/bold cyan]")
        console.print("1. Web Scanner")
        console.print("2. DNS Intelligence")
        console.print("3. IP Intelligence")
        console.print("4. SSL/TLS Intelligence")
        console.print("5. Email Security Intelligence")
        console.print("6. Unified Analysis")
        console.print("7. Generate HTML Report")
        console.print("8. Network Scanner")
        console.print("9. Web Vulnerability Scanner")
        console.print("0. Exit")

        choice = input("\nCyberwolf > ").strip()

        if choice == "1":
            web_scanner_menu()

        elif choice == "2":
            domain = input("\nTarget Domain: ").strip()
            scan_domain(domain)

        elif choice == "3":
            ip = input("\nTarget IP Address: ").strip()
            scan_ip(ip)

        elif choice == "4":
            domain = input("\nTarget Domain: ").strip()
            scan_tls(domain)

        elif choice == "5":
            domain = input("\nTarget Domain: ").strip()
            scan_email_security(domain)

        elif choice == "6":
            target = input("\nAuthorized Target Domain: ").strip()
            run_unified_analysis(target)

        elif choice == "7":
            generate_latest_html_report()

        elif choice == "8":
            network_scanner_menu()

        elif choice == "9":
            web_vulnerability_menu()

        elif choice == "0":
            console.print("[yellow]Cyberwolf shutting down...[/yellow]")
            break

        else:
            console.print("[red]Invalid selection![/red]")


if __name__ == "__main__":
    main()
