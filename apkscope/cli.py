"""Command line: `apkscope scan app.apk`, `apkscope serve`, `apkscope doctor`."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from apkscope import __version__
from apkscope.config import get_settings
from apkscope.schemas import ScanDetail, Severity

app = typer.Typer(add_completion=False, help="Analyse an Android APK and the server APIs it talks to.")
console = Console()

SEVERITY_STYLE = {
    Severity.critical: "bold white on red",
    Severity.high: "bold red",
    Severity.medium: "yellow",
    Severity.low: "cyan",
    Severity.info: "dim",
}
SEVERITY_ORDER = [Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info]


def _print_detail(d: ScanDetail) -> None:
    console.rule(f"[bold]APKScope scan #{d.id}[/bold]  {d.filename}")
    console.print(f"SHA-256  {d.sha256}\nStatus   {d.status.value}")
    if d.error:
        console.print(f"[red]Error: {d.error}[/red]")
    m = d.manifest
    if m is None:
        return

    console.print()
    console.print(f"[bold]{m.package}[/bold]  {m.app_label or ''}  v{m.version_name} ({m.version_code})")
    console.print(f"minSdk {m.min_sdk}  targetSdk {m.target_sdk}  debuggable {m.debuggable}  allowBackup {m.allow_backup}")
    ct = "[red]allowed[/red]" if m.cleartext_traffic_effective else "[green]blocked[/green]"
    console.print(f"Cleartext HTTP: {ct}  ({m.cleartext_reason})")
    if m.network_security_config:
        nsc = m.network_security_config
        console.print(
            f"Network security config: {nsc.source or m.network_security_config_ref} "
            f"({len(nsc.domain_configs)} domain-config)" + (f" [red]{nsc.parse_error}[/red]" if nsc.parse_error else "")
        )

    dangerous = [p for p in m.permissions if p.protection_level == "dangerous"]
    console.print(f"\nPermissions: {len(m.permissions)} ({len(dangerous)} dangerous)")
    for p in dangerous:
        console.print(f"  [yellow]•[/yellow] {p.name}")

    exported = m.exported_components
    if exported:
        t = Table(title=f"Exported components ({len(exported)})", show_lines=False)
        for col in ("Type", "Name", "Why", "Permission"):
            t.add_column(col)
        for c in exported:
            t.add_row(c.type, c.name, c.exported_reason, c.permission or c.read_permission or "[red]none[/red]")
        console.print(t)

    if m.deep_links:
        console.print(f"\nDeep links ({len(m.deep_links)}):")
        for link in m.deep_links[:25]:
            console.print(f"  {link.url}  → {link.component}" + ("  [green](verified)[/green]" if link.auto_verify else ""))

    if m.issues:
        t = Table(title=f"Static issues ({len(m.issues)})")
        t.add_column("Severity")
        t.add_column("Rule", overflow="fold")
        t.add_column("Title")
        t.add_column("Where", overflow="fold")
        for issue in sorted(m.issues, key=lambda i: SEVERITY_ORDER.index(i.severity)):
            t.add_row(
                f"[{SEVERITY_STYLE[issue.severity]}]{issue.severity.value}[/]",
                issue.id,
                issue.title,
                issue.location or "",
            )
        console.print(t)

    dec = d.decompile
    if dec:
        console.print()
        if dec.ok:
            console.print(
                f"[green]Decompiled[/green] {dec.java_files} Java files in {dec.duration_seconds}s "
                f"(jadx {dec.jadx_version}) → {dec.output_dir}"
            )
        else:
            console.print(f"[red]Decompilation failed[/red]: {dec.message}")
        if dec.ok and dec.message:
            console.print(f"[yellow]{dec.message}[/yellow]")
        for b in dec.js_bundles[:5]:
            console.print(f"JS bundle: {b.path} ({b.size:,} bytes{', Hermes bytecode' if b.hermes else ''})")


@app.command()
def scan(
    apk: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True, help="Path to the .apk"),
    decompile: bool = typer.Option(True, "--decompile/--no-decompile", help="Run jadx"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write the full result as JSON"),
    as_json: bool = typer.Option(False, "--json", help="Print JSON to stdout instead of tables"),
) -> None:
    """Analyse an APK: manifest (androguard) and decompilation (jadx)."""
    from apkscope.db import init_db
    from apkscope.pipeline import create_scan, run_scan
    from apkscope.storage import UploadError

    init_db()
    try:
        with apk.open("rb") as fh:
            new = create_scan(fh, apk.name)
    except UploadError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc

    if as_json:
        detail = run_scan(new.id, do_decompile=decompile)
    else:
        with console.status("Analysing manifest" + (" and decompiling with jadx" if decompile else "") + "…"):
            detail = run_scan(new.id, do_decompile=decompile)

    payload = detail.model_dump(mode="json")
    if output:
        output.write_text(json.dumps(payload, indent=2))
    if as_json:
        typer.echo(json.dumps(payload, indent=2))
    else:
        _print_detail(detail)
        if output:
            console.print(f"\nJSON written to {output}")
    if detail.status.value == "failed":
        raise typer.Exit(1)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind address"),
    port: int = typer.Option(8000, help="Port"),
    reload: bool = typer.Option(False, help="Auto-reload on code changes"),
) -> None:
    """Start the API server (Swagger UI at /docs)."""
    import uvicorn

    uvicorn.run("apkscope.api.app:app", host=host, port=port, reload=reload)


@app.command()
def doctor() -> None:
    """Check that jadx, Java and the data directory are usable."""
    import shutil

    from apkscope.analysis.decompiler import jadx_version

    s = get_settings()
    s.ensure_dirs()
    jadx = s.resolved_jadx()
    console.print(f"APKScope {__version__}")
    console.print(f"Data dir: {s.data_dir.resolve()}")
    console.print(f"jadx:     {jadx or '[red]not found[/red]'} {jadx_version(s) or ''}")
    console.print(f"java:     {shutil.which('java') or '[red]not found[/red]'}")
    if not jadx:
        raise typer.Exit(1)


def _version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", help="Show version and exit", is_eager=True, callback=_version
    ),
) -> None:
    """Analyse an Android APK and the server APIs it talks to."""


if __name__ == "__main__":  # pragma: no cover
    app()
