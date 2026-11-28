from rich.console import Console
from rich.panel import Panel

from cyberwolf.modules.web_scanner import scan_website
from cyberwolf.modules.dns_intelligence import scan_domain
from cyberwolf.modules.ip_intelligence import scan_ip
from cyberwolf.modules.ssl_tls_intelligence import scan_tls
from cyberwolf.modules.email_security_intelligence import scan_email_security

from cyberwolf.core.report_engine import calculate_risk, save_report
from cyberwolf.core.unified_analysis import run_unified_analysis
from cyberwolf.core.html_report import generate_latest_html_report

console = Console()


def banner():
    console.print(
        Panel(
            "[bold cyan]CYBERWOLF[/bold cyan]\n"
            "Cybersecurity Analysis Platform\n"
            "Version 0.9.0",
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

        elif choice == "0":
            console.print("[yellow]Cyberwolf shutting down...[/yellow]")
            break

        else:
            console.print("[red]Invalid selection![/red]")


if __name__ == "__main__":
    main()
