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


def _host_notes(h) -> str:
    notes = []
    if h.third_party:
        notes.append("[dim]third-party[/dim]")
    if h.non_production:
        notes.append("[yellow]non-prod[/yellow]")
    return " ".join(notes)


def _print_inventory(endpoints, hosts, secrets, limit: int = 40) -> None:
    if hosts:
        t = Table(title=f"Hosts ({len(hosts)})")
        for col in ("Host", "Schemes", "Endpoints", "Notes"):
            t.add_column(col)
        for h in hosts:
            t.add_row(h.host, ",".join(h.schemes), str(h.endpoint_count), _host_notes(h))
        console.print(t)
    api = [e for e in endpoints if e.likely_api]
    if api:
        t = Table(title=f"API endpoints ({len(api)} of {len(endpoints)} URLs)")
        t.add_column("Method")
        t.add_column("URL", overflow="fold")
        t.add_column("Auth")
        t.add_column("Found in", overflow="fold")
        for e in api[:limit]:
            o = e.occurrences[0] if e.occurrences else None
            where = f"{o.file.rsplit('/', 1)[-1]}:{o.line}" if o else ""
            if len(e.occurrences) > 1:
                where += f" (+{len(e.occurrences) - 1})"
            t.add_row(e.method, e.url, e.auth_style.value, where)
        console.print(t)
        if len(api) > limit:
            console.print(f"[dim]… {len(api) - limit} more; use --json or the API for the full list[/dim]")
    if secrets:
        t = Table(title=f"Hardcoded secrets ({len(secrets)})")
        t.add_column("Severity")
        t.add_column("Type")
        t.add_column("Value (redacted)", overflow="fold")
        t.add_column("Where", overflow="fold")
        for x in sorted(secrets, key=lambda i: SEVERITY_ORDER.index(i.severity)):
            t.add_row(f"[{SEVERITY_STYLE[x.severity]}]{x.severity.value}[/]", x.title, x.redacted, f"{x.location.file}:{x.location.line}")
        console.print(t)


def _print_detail(d: ScanDetail) -> None:
    console.rule(f"[bold]APKScope scan #{d.id}[/bold]  {d.filename}")
    console.print(f"SHA-256  {d.sha256}\nFormat   {d.format.upper()}\nStatus   {d.status.value}")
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
    apk: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True, help="Path to the .apk or .aab"),
    decompile: bool = typer.Option(True, "--decompile/--no-decompile", help="Run jadx"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write the full result as JSON"),
    as_json: bool = typer.Option(False, "--json", help="Print JSON to stdout instead of tables"),
    pdf: Path | None = typer.Option(None, "--pdf", help="Also write the PDF report here"),
) -> None:
    """Analyse an APK or App Bundle (.aab): manifest, decompilation, API endpoints, secrets
    and static findings."""
    from apkscope.db import init_db
    from apkscope.pipeline import create_scan, get_inventory, run_scan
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
        detail = _run_with_status(new.id, decompile)

    endpoints, hosts, secrets = get_inventory(new.id)
    payload = detail.model_dump(mode="json")
    payload["hosts"] = [h.model_dump(mode="json") for h in hosts]
    payload["endpoints"] = [e.model_dump(mode="json") for e in endpoints]
    payload["secrets"] = [x.model_dump(mode="json") for x in secrets]
    if output:
        output.write_text(json.dumps(payload, indent=2))
    if pdf:
        from apkscope.pipeline import get_report
        from apkscope.reporting.pdf import render_pdf

        pdf.write_bytes(render_pdf(get_report(new.id)))
    if as_json:
        typer.echo(json.dumps(payload, indent=2))
    else:
        _print_detail(detail)
        _print_inventory(endpoints, hosts, secrets)
        console.print(f"\nScan id: {new.id}. Full report: apkscope report {new.id} --format pdf")
        if output:
            console.print(f"JSON written to {output}")
        if pdf:
            console.print(f"PDF written to {pdf}")
        stats = detail.extraction_stats or {}
        if stats.get("files_skipped_large"):
            console.print(f"[yellow]{stats['files_skipped_large']} file(s) skipped as too large "
                          "(APKSCOPE_MAX_SOURCE_FILE_MB / APKSCOPE_MAX_BUNDLE_MB).[/yellow]")
        if stats.get("truncated"):
            console.print("[yellow]Extraction hit its time limit; results are partial "
                          "(APKSCOPE_EXTRACTION_TIMEOUT_SECONDS).[/yellow]")
    if detail.status.value == "failed":
        raise typer.Exit(1)


def _run_with_status(scan_id: int, decompile: bool):
    """Run the scan in a worker thread and show its stage and file progress."""
    import threading

    from apkscope.pipeline import get_scan_detail, run_scan

    box: dict = {}

    def work() -> None:
        try:
            box["detail"] = run_scan(scan_id, do_decompile=decompile)
        except BaseException as exc:  # noqa: BLE001 - re-raised in the main thread
            box["error"] = exc

    labels = {"analyzing": "Analysing manifest", "decompiling": "Decompiling with jadx",
              "extracting": "Extracting APIs and secrets", "listing": "Listing files",
              "constants": "Reading constants", "scanning": "Scanning files", "inventory": "Building endpoint inventory"}
    t = threading.Thread(target=work, daemon=True)
    t.start()
    with console.status("Starting…") as status:
        while t.is_alive():
            t.join(0.5)
            try:
                p = get_scan_detail(scan_id).progress
            except Exception:  # noqa: BLE001 - progress is cosmetic
                p = None
            if p is not None:
                text = labels.get(p.stage, p.stage)
                if p.total:
                    text += f" {p.done:,}/{p.total:,} ({100 * p.done // p.total}%)"
                status.update(text + "…")
    if "error" in box:
        raise box["error"]
    return box["detail"]


@app.command()
def hosts(scan_id: int = typer.Argument(..., help="Scan id from `apkscope scan`")) -> None:
    """List the hosts found in a scan and whether they are confirmed for active checks."""
    from apkscope.db import init_db
    from apkscope.pipeline import get_inventory

    init_db()
    try:
        _eps, host_list, _secrets = get_inventory(scan_id)
    except LookupError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    t = Table(title=f"Hosts in scan #{scan_id}")
    for col in ("Host", "Endpoints", "Schemes", "Notes", "Confirmed"):
        t.add_column(col)
    for h in host_list:
        t.add_row(h.host, str(h.endpoint_count), ",".join(h.schemes), _host_notes(h),
                  "[green]yes[/green]" if h.confirmed else "no")
    console.print(t)


@app.command()
def confirm(
    scan_id: int = typer.Argument(...),
    host: str = typer.Argument(..., help="Host name as listed by `apkscope hosts`"),
    authorised: bool = typer.Option(False, "--i-am-authorised", help="State that you own or may test this host"),
    revoke: bool = typer.Option(False, "--revoke", help="Remove the confirmation"),
) -> None:
    """Confirm a host for active checks (or revoke it)."""
    from apkscope.checks.service import find_host, set_host_confirmation
    from apkscope.db import init_db

    init_db()
    if not revoke and not authorised:
        console.print("[red]Pass --i-am-authorised to confirm you own this host or are authorised to test it.[/red]")
        raise typer.Exit(2)
    from apkscope.checks import NotVerifiedError

    try:
        h = find_host(scan_id, host)
        h = set_host_confirmation(scan_id, h.id, not revoke)
    except LookupError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    except NotVerifiedError as exc:
        _print_challenge(exc.challenge)
        raise typer.Exit(3) from exc
    how = f" (ownership proven by {h.verification})" if h.verification else ""
    console.print(f"{h.host}: {'confirmed' if h.confirmed else 'not confirmed'}{how}")


def _print_challenge(c) -> None:
    console.print(f"[yellow]Prove that you control {c.host} before APKScope sends it any request.[/yellow]")
    console.print("Do one of these, then run the confirm command again:\n")
    console.print(f"  1. DNS: add a TXT record on [bold]{c.dns_names[0]}[/bold] with the value")
    console.print(f"     [bold]{c.dns_value}[/bold]")
    console.print("     (a record on a parent domain, e.g. _apkscope.<your-domain>, covers its subdomains)")
    console.print(f"  2. HTTP: serve this text at [bold]{c.file_url}[/bold]")
    console.print(f"     [bold]{c.file_content}[/bold]")


@app.command()
def verify(
    scan_id: int = typer.Argument(...),
    host: str = typer.Argument(..., help="Host name as listed by `apkscope hosts`"),
) -> None:
    """Show how to prove ownership of a host (needed before active checks)."""
    from apkscope.checks.service import find_host, host_challenge
    from apkscope.checks.verify import is_exempt
    from apkscope.db import init_db

    init_db()
    try:
        h = find_host(scan_id, host)
        c = host_challenge(scan_id, h.id)
    except LookupError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    if is_exempt(c.host):
        console.print(f"{c.host} is a private or loopback address: no proof needed.")
        return
    _print_challenge(c)


@app.command()
def check(
    scan_id: int = typer.Argument(...),
    host: list[str] = typer.Option(..., "--host", "-H", help="Confirmed host to test (repeatable)"),
    auth_header: str | None = typer.Option(None, "--auth-header", help="'Name: value' for a test account; never stored"),
    only: list[str] = typer.Option([], "--check", help="Run only these checks (repeatable)"),
    max_requests: int = typer.Option(300, help="Hard cap on requests for the run"),
    delay_ms: int = typer.Option(100, help="Pause between requests"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask for confirmation"),
) -> None:
    """Run active checks (GET/HEAD/OPTIONS only) against confirmed hosts."""
    from apkscope.checks import NotConfirmedError
    from apkscope.checks.service import execute_run, find_host, start_run
    from apkscope.db import init_db
    from apkscope.schemas import CHECK_IDS, CheckRunRequest

    init_db()
    try:
        ids = [find_host(scan_id, h).id for h in host]
        req = CheckRunRequest(host_ids=ids, checks=list(only) or list(CHECK_IDS), auth_header=auth_header,
                              max_requests=max_requests, delay_ms=delay_ms)
        if not yes:
            typer.confirm(
                f"Send up to {max_requests} live requests to {', '.join(host)}? Only continue if you are authorised",
                abort=True,
            )
        run = start_run(scan_id, req)
    except NotConfirmedError as exc:
        console.print(f"[red]{exc}[/red]\nUse: apkscope confirm {scan_id} HOST --i-am-authorised")
        raise typer.Exit(3) from exc
    except (LookupError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    with console.status("Running active checks…"):
        result = execute_run(run.id, req)
    for line in result.log:
        console.print(f"[dim]{line}[/dim]")
    if result.error:
        console.print(f"[red]{result.error}[/red]")
        raise typer.Exit(1)
    console.print(f"Run #{result.id}: {result.requests_sent} requests, {result.findings} finding(s). "
                  f"See `apkscope report {scan_id}`.")


@app.command()
def report(
    scan_id: int = typer.Argument(...),
    fmt: str = typer.Option("json", "--format", "-f", help="json or pdf"),
    output: Path | None = typer.Option(None, "--output", "-o", help="File to write (default: apkscope-<id>.<fmt>)"),
) -> None:
    """Export the full report (findings, evidence, fixes, endpoints) as JSON or PDF."""
    from apkscope.db import init_db
    from apkscope.pipeline import get_report
    from apkscope.reporting.pdf import render_pdf

    init_db()
    if fmt not in ("json", "pdf"):
        console.print("[red]--format must be json or pdf[/red]")
        raise typer.Exit(2)
    try:
        rep = get_report(scan_id)
    except LookupError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    output = output or Path(f"apkscope-{scan_id}.{fmt}")
    if fmt == "pdf":
        output.write_bytes(render_pdf(rep))
    else:
        output.write_text(rep.model_dump_json(indent=2))
    counts = ", ".join(f"{n} {s}" for s, n in rep.severity_counts.items() if n)
    console.print(f"{len(rep.findings)} findings ({counts or 'none'}) → {output}")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind address"),
    port: int = typer.Option(8000, help="Port"),
    reload: bool = typer.Option(False, help="Auto-reload on code changes"),
) -> None:
    """Start the API server (Swagger UI at /docs)."""
    import uvicorn

    from apkscope.logs import configure_logging

    configure_logging(get_settings().log_level)
    uvicorn.run("apkscope.api.app:app", host=host, port=port, reload=reload)


@app.command()
def doctor() -> None:
    """Check that jadx, Java and the data directory are usable."""
    from apkscope.analysis.decompiler import jadx_version
    from apkscope.tooling import MIN_JAVA, find_java

    s = get_settings()
    s.ensure_dirs()
    jadx = s.resolved_jadx()
    java, java_major = find_java(s)
    java_ok = bool(java_major and java_major >= MIN_JAVA)
    console.print(f"APKScope  {__version__}")
    console.print(f"Data dir: {s.data_dir.resolve()}")
    console.print(f"Dashboard:{' ' + str(s.frontend_dir) if (s.frontend_dir / 'index.html').is_file() else ' [yellow]not built (API only)[/yellow]'}")
    console.print(f"jadx:     {jadx or '[red]not found[/red]'} {jadx_version(s) or ''}")
    console.print(
        f"java:     {java or '[red]not found[/red]'}"
        + (f" (Java {java_major})" if java_major else "")
        + ("" if java_ok or not java else f" [red]needs Java {MIN_JAVA}+[/red]")
    )
    if not jadx or not java_ok:
        console.print("Run [bold]apkscope setup[/bold] to install what is missing.")
        raise typer.Exit(1)


@app.command()
def setup(
    force: bool = typer.Option(False, "--force", help="Reinstall even if already present"),
) -> None:
    """Download jadx (and a Java runtime if none is installed) into the data directory."""
    from apkscope import tooling

    s = get_settings()
    s.ensure_dirs()
    console.print(f"Tools go in {tooling.tools_dir(s)}")
    java, major = tooling.find_java(s)
    if force or not major or major < tooling.MIN_JAVA:
        console.print(f"Downloading a Java {tooling.JAVA_FEATURE_VERSION} runtime (Eclipse Temurin)...")
        try:
            home = tooling.install_java(s)
        except Exception as exc:  # network, unsupported platform
            console.print(f"[red]Could not install Java:[/red] {exc}")
            console.print("Install Java 11 or newer yourself (https://adoptium.net) and run setup again.")
            raise typer.Exit(1) from exc
        console.print(f"Java ready: {home}")
    else:
        console.print(f"Java {major} found: {java}")
    if force or not s.resolved_jadx():
        console.print(f"Downloading jadx {tooling.JADX_VERSION}...")
        try:
            exe = tooling.install_jadx(s)
        except Exception as exc:
            console.print(f"[red]Could not install jadx:[/red] {exc}")
            raise typer.Exit(1) from exc
        console.print(f"jadx ready: {exe}")
    else:
        console.print(f"jadx found: {s.resolved_jadx()}")
    console.print("[green]Setup complete.[/green] Start the dashboard with [bold]apkscope serve[/bold].")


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
