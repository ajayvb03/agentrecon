from __future__ import annotations

import asyncio
from pathlib import Path

import structlog
import typer
from rich.console import Console
from rich.table import Table

from agentrecon import __version__
from agentrecon.config import ScanConfig
from agentrecon.graph.models import Severity
from agentrecon.runner.orchestrator import run

app = typer.Typer(
    name="agentrecon",
    help="Maps the attack surface of AI agent deployments. Mapping tool, not attack tool.",
    add_completion=False,
)
console = Console()

_SEVERITY_COLOR = {
    Severity.critical: "bold red",
    Severity.high: "red",
    Severity.medium: "yellow",
    Severity.low: "blue",
    Severity.info: "dim",
}


def _configure_logging(verbose: bool) -> None:
    level = "DEBUG" if verbose else "INFO"
    structlog.configure(
        wrapper_class=structlog.make_filtering_bound_logger(
            __import__("logging").getLevelName(level)
        ),
        processors=[
            structlog.stdlib.add_log_level,
            structlog.dev.ConsoleRenderer(),
        ],
    )


@app.command()
def scan(
    config: Path = typer.Option(..., "--config", "-c", help="Path to scan config YAML"),
    output_json: Path | None = typer.Option(None, "--json", help="Override JSON output path"),
    output_markdown: Path | None = typer.Option(
        None, "--markdown", "--md", help="Override Markdown output path"
    ),
    output_mermaid: Path | None = typer.Option(
        None, "--mermaid", "--mmd", help="Override Mermaid output path"
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose logging"),
) -> None:
    """Run an attack surface scan against an AI agent deployment."""
    _configure_logging(verbose)

    if not config.exists():
        console.print(f"[red]Config file not found:[/red] {config}")
        raise typer.Exit(1)

    try:
        scan_config = ScanConfig.from_yaml(config)
    except Exception as exc:
        console.print(f"[red]Config parse error:[/red] {exc}")
        raise typer.Exit(1) from None

    # CLI overrides take precedence over config file
    if output_json:
        scan_config.output.json = output_json
    if output_markdown:
        scan_config.output.markdown = output_markdown
    if output_mermaid:
        scan_config.output.mermaid = output_mermaid

    try:
        graph = asyncio.run(run(scan_config))
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/yellow]")
        raise typer.Exit(1) from None
    except Exception as exc:
        console.print(f"[red]Scan error:[/red] {exc}")
        raise typer.Exit(1) from None

    # Summary table
    summary = Table(title=f"Scan complete: {graph.target}", show_header=True)
    summary.add_column("Metric", style="cyan")
    summary.add_column("Count", justify="right")
    summary.add_row("Components discovered", str(len(graph.components)))
    summary.add_row("Edges mapped", str(len(graph.edges)))
    summary.add_row("Findings", str(len(graph.findings)))
    console.print(summary)

    if graph.findings:
        findings_table = Table(title="Findings", show_header=True)
        findings_table.add_column("Severity", min_width=8)
        findings_table.add_column("Rule", style="yellow")
        findings_table.add_column("Evidence")
        for finding in sorted(
            graph.findings,
            key=lambda f: list(Severity).index(f.severity),
            reverse=True,
        ):
            color = _SEVERITY_COLOR.get(finding.severity, "white")
            findings_table.add_row(
                f"[{color}]{finding.severity.value.upper()}[/{color}]",
                finding.rule_id,
                finding.evidence[:80],
            )
        console.print(findings_table)

    if scan_config.output.json:
        console.print(f"[dim]JSON graph → {scan_config.output.json}[/dim]")
    if scan_config.output.markdown:
        console.print(f"[dim]Markdown report → {scan_config.output.markdown}[/dim]")
    if scan_config.output.mermaid:
        console.print(f"[dim]Mermaid diagram → {scan_config.output.mermaid}[/dim]")

    # Exit non-zero if high/critical findings
    has_critical = any(
        f.severity in (Severity.critical, Severity.high) for f in graph.findings
    )
    if has_critical:
        raise typer.Exit(2)


@app.command()
def version() -> None:
    """Print version and exit."""
    console.print(f"agentrecon {__version__}")


if __name__ == "__main__":
    app()
