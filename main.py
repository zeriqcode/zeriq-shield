
import re
import ipaddress
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import BarColumn, Progress, TextColumn

console = Console()

VERSION = "1.0.0"

KEYWORDS = [
    "login", "verify", "password", "secure",
    "account", "update", "wallet", "reward",
    "confirm", "urgent", "signin", "payment"
]

SUSPICIOUS_TLDS = {
    "zip", "mov", "click", "top", "xyz"
}


def banner():
    console.clear()
    console.print(Panel(
        "[bold green]Z E R I Q  S H I E L D[/bold green]\n"
        "[dim]URL Security Analyzer | v1.0.0[/dim]\n"
        "[dim]Analyze. Detect. Protect.[/dim]",
        border_style="green"
    ))


def analyze_url(url):
    url = url.strip()

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        domain = parsed.hostname or ""

        if not domain or parsed.scheme not in ("http", "https"):
            raise ValueError("Invalid HTTP or HTTPS URL")

        if any(char.isspace() for char in url):
            raise ValueError("URL contains whitespace")

        # Validate the port if one is present.
        _ = parsed.port

    except ValueError as error:
        return {"error": str(error)}

    score = 0
    findings = []

    def flag(message, points):
        nonlocal score
        score += points
        findings.append({
            "indicator": message,
            "points": points
        })

    if parsed.scheme == "http":
        flag("Unencrypted HTTP connection", 15)

    try:
        ipaddress.ip_address(domain)
        flag("IP address used instead of domain", 25)
    except ValueError:
        pass

    if len(url) > 100:
        flag("Unusually long URL", 10)

    if "@" in parsed.netloc:
        flag("User information in URL authority", 25)

    if domain.count(".") > 3:
        flag("Multiple domain labels", 10)

    if "xn--" in domain:
        flag("Punycode domain detected", 15)

    if domain.count("-") > 3:
        flag("Multiple domain hyphens", 10)

    if re.search(r"%[0-9a-fA-F]{2}", url):
        flag("Percent-encoded characters detected", 5)

    tld = domain.split(".")[-1]

    if tld in SUSPICIOUS_TLDS:
        flag("TLD requiring additional scrutiny", 5)

    matches = [
        word for word in KEYWORDS
        if word in url.lower()
    ]

    if matches:
        flag(
            "Sensitive keywords: " + ", ".join(matches),
            min(len(matches) * 5, 20)
        )

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH"
    elif score >= 30:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {
        "url": url,
        "domain": domain,
        "score": score,
        "risk": risk,
        "findings": findings,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


def display_results(result):
    if "error" in result:
        console.print(result["error"], style="red", markup=False)
        return

    colors = {
        "LOW": "green",
        "MEDIUM": "yellow",
        "HIGH": "red"
    }

    color = colors[result["risk"]]

    table = Table(
        title="ZERIQ Shield Analysis",
        border_style="green"
    )

    table.add_column("Property", style="cyan")
    table.add_column("Result")

    from rich.text import Text

    table.add_row("URL", Text(result["url"]))
    table.add_row("Domain", Text(result["domain"]))
    table.add_row("Risk score", f'{result["score"]}/100')
    table.add_row(
        "Risk level",
        f'[{color}]{result["risk"]}[/{color}]'
    )

    console.print(table)

    with Progress(
        TextColumn("Risk Score"),
        BarColumn(complete_style=color),
        TextColumn("{task.completed}/100"),
        console=console
    ) as progress:
        progress.add_task(
            "Risk",
            total=100,
            completed=result["score"]
        )

    console.print("\n[bold]Detected Indicators[/bold]")

    if result["findings"]:
        for finding in result["findings"]:
            console.print(
                f'[-] {finding["indicator"]} '
                f'(+{finding["points"]})',
                style="yellow",
                markup=False
            )
    else:
        console.print(
            "[green][+] No configured indicators detected.[/green]"
        )

    console.print(
        "\n[dim]Heuristic analysis only. "
        "A low score does not guarantee safety.[/dim]"
    )


def export_report(result):
    folder = Path("reports")
    folder.mkdir(exist_ok=True)

    filename = folder / (
        datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        + ".json"
    )

    filename.write_text(
        json.dumps(result, indent=4),
        encoding="utf-8"
    )

    console.print(
        f"[green][+] Report saved: {filename}[/green]"
    )


def single_scan():
    url = console.input("\n[cyan]Enter URL: [/cyan]")
    result = analyze_url(url)

    display_results(result)

    if "error" not in result:
        choice = console.input("\nExport report? (y/n): ")

        if choice.lower() == "y":
            export_report(result)


def batch_scan():
    filename = console.input(
        "\n[cyan]Enter TXT file path: [/cyan]"
    )

    try:
        urls = Path(filename).expanduser().read_text(
            encoding="utf-8"
        ).splitlines()

        results = []

        for url in urls:
            if url.strip():
                result = analyze_url(url)
                display_results(result)
                results.append(result)

        if results:
            export_report(results)

    except (OSError, UnicodeError):
        console.print("[red]Unable to read file.[/red]")


def main():
    banner()

    while True:
        console.print("\n[green][1][/green] Analyze URL")
        console.print("[green][2][/green] Batch analysis")
        console.print("[green][3][/green] About")
        console.print("[green][4][/green] Exit")

        choice = console.input(
            "\n[bold green]SHIELD > [/bold green]"
        ).strip()

        if choice == "1":
            single_scan()

        elif choice == "2":
            batch_scan()

        elif choice == "3":
            console.print(Panel(
                f"ZERIQ Shield v{VERSION}\n"
                "Open-source URL security analyzer.\n"
                "Offline analysis. No website visits.\n"
                "Developed by ZERIQ.",
                border_style="green"
            ))

        elif choice == "4":
            console.print("[green]Shield terminated.[/green]")
            break

        else:
            console.print("[red]Invalid option.[/red]")


if __name__ == "__main__":
    main()
