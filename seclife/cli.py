"""CLI entrypoint for seclife."""

import json
import logging
import sys
from typing import List, Optional, Tuple

import click

from seclife import __version__
from seclife.models import SCHEMA_VERSION, InventoryItem


@click.group()
@click.version_option(version=__version__, prog_name="seclife")
def main() -> None:
    """seclife – Secrets Lifecycle Auditor."""


@main.command()
def version() -> None:
    """Print version and schema information."""
    info = {
        "version": __version__,
        "schemaVersion": SCHEMA_VERSION,
    }
    click.echo(json.dumps(info, indent=2))


@main.command()
@click.argument("file", type=click.Path(exists=True))
@click.option(
    "--strict", is_flag=True, default=False, help="Fail on validation warnings."
)
def validate(file: str, strict: bool) -> None:
    """Validate an inventory JSON file against the schema."""
    try:
        with open(file) as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        click.echo(f"Error reading {file}: {exc}", err=True)
        sys.exit(1)

    items = data if isinstance(data, list) else [data]
    errors = 0
    for idx, raw in enumerate(items):
        try:
            InventoryItem(**raw)
        except Exception as exc:
            click.echo(f"Item {idx}: validation failed – {exc}", err=True)
            errors += 1

    if errors:
        click.echo(f"{errors} validation error(s).", err=True)
        sys.exit(1)

    click.echo(f"OK – {len(items)} item(s) validated.")


@main.group()
def scan() -> None:
    """Scan cloud providers for secrets."""


@scan.command(name="aws")
@click.option("--profile", default=None, help="AWS profile name.")
@click.option(
    "--regions",
    default=None,
    help="Comma-separated list of AWS regions.",
)
@click.option(
    "--out",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write inventory JSON to this file.",
)
@click.option(
    "--include-policy",
    is_flag=True,
    default=False,
    help="Fetch resource policies for Secrets Manager secrets.",
)
@click.option(
    "--cloudtrail",
    is_flag=True,
    default=False,
    help="Query CloudTrail for usage signals.",
)
def scan_aws(
    profile: Optional[str],
    regions: Optional[str],
    output_file: Optional[str],
    include_policy: bool,
    cloudtrail: bool,
) -> None:
    """Scan AWS Secrets Manager and SSM Parameter Store."""
    from seclife.scanner_aws import scan_aws as do_scan

    logging.basicConfig(
        level=logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    region_list = [r.strip() for r in regions.split(",")] if regions else None

    items = do_scan(
        profile=profile,
        regions=region_list,
        include_policy=include_policy,
    )

    if cloudtrail and items:
        from seclife.collector_cloudtrail import collect_cloudtrail_signals
        from seclife.scanner_aws import _build_session

        session = _build_session(profile)
        scan_regions = region_list or [session.region_name or "us-east-1"]
        items = collect_cloudtrail_signals(session, items, scan_regions)

    payload = [json.loads(item.json(by_alias=True)) for item in items]
    serialized = json.dumps(payload, indent=2, default=str)

    if output_file:
        with open(output_file, "w") as fh:
            fh.write(serialized)
        click.echo(f"Wrote {len(items)} item(s) to {output_file}")
    else:
        click.echo(serialized)


@scan.command(name="github")
@click.option("--org", required=True, help="GitHub organization name.")
@click.option(
    "--repos",
    default=None,
    help="Comma-separated list of repos to scan. Omit to scan all.",
)
@click.option(
    "--out",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write inventory JSON to this file.",
)
@click.option(
    "--workflow-scan",
    is_flag=True,
    default=False,
    help="Scan workflow files for secret references.",
)
def scan_github_cmd(
    org: str,
    repos: Optional[str],
    output_file: Optional[str],
    workflow_scan: bool,
) -> None:
    """Scan GitHub Actions secrets (org, repo, environment)."""
    from seclife.scanner_github import scan_github as do_scan

    logging.basicConfig(
        level=logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    repo_list = [r.strip() for r in repos.split(",")] if repos else None

    items = do_scan(org=org, repos=repo_list)

    if workflow_scan and items:
        import os

        from seclife.collector_github_workflows import collect_workflow_signals
        from seclife.scanner_github import GitHubClient

        token = os.environ.get("GITHUB_TOKEN", "")
        if token:
            client = GitHubClient(token)
            scan_repos = repo_list
            if scan_repos is None:
                scan_repos = list(
                    {
                        i.github_metadata.repo
                        for i in items
                        if i.github_metadata and i.github_metadata.repo
                    }
                )
            if scan_repos:
                items = collect_workflow_signals(client, items, org, scan_repos)

    payload = [json.loads(item.json(by_alias=True)) for item in items]
    serialized = json.dumps(payload, indent=2, default=str)

    if output_file:
        with open(output_file, "w") as fh:
            fh.write(serialized)
        click.echo(f"Wrote {len(items)} item(s) to {output_file}")
    else:
        click.echo(serialized)


@main.command(name="analyze")
@click.option(
    "--in",
    "input_files",
    multiple=True,
    type=click.Path(exists=True),
    required=True,
    help="Inventory JSON file(s) to analyze. Repeat for multiple files.",
)
@click.option(
    "--out",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write findings JSON to this file.",
)
def analyze_cmd(
    input_files: Tuple[str, ...],
    output_file: Optional[str],
) -> None:
    """Analyze inventory files and produce findings."""
    from seclife.engine import analyze

    all_items: List[InventoryItem] = []
    for path in input_files:
        try:
            with open(path) as fh:
                data = json.load(fh)
        except (json.JSONDecodeError, OSError) as exc:
            click.echo(f"Error reading {path}: {exc}", err=True)
            sys.exit(1)
        raw_items = data if isinstance(data, list) else [data]
        for raw in raw_items:
            all_items.append(InventoryItem(**raw))

    findings = analyze(all_items)

    payload = [json.loads(f.json(by_alias=True)) for f in findings]
    serialized = json.dumps(payload, indent=2, default=str)

    if output_file:
        with open(output_file, "w") as fh:
            fh.write(serialized)
        click.echo(f"Wrote {len(findings)} finding(s) to {output_file}")
    else:
        click.echo(serialized)


@main.command(name="report")
@click.option(
    "--in",
    "input_file",
    required=True,
    type=click.Path(exists=True),
    help="Findings JSON file.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["md", "json"], case_sensitive=False),
    default="md",
    help="Report format.",
)
@click.option(
    "--out",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write report to this file.",
)
@click.option(
    "--threshold",
    default="low",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    help="Minimum severity to report. Exit 1 if findings at or above threshold.",
)
def report_cmd(
    input_file: str,
    fmt: str,
    output_file: Optional[str],
    threshold: str,
) -> None:
    """Generate a report from findings JSON."""
    from seclife.models import Finding
    from seclife.report import (
        findings_above_threshold,
        generate_json,
        generate_markdown,
    )

    try:
        with open(input_file) as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        click.echo(f"Error reading {input_file}: {exc}", err=True)
        sys.exit(2)

    raw_list = data if isinstance(data, list) else [data]
    try:
        findings = [Finding(**r) for r in raw_list]
    except Exception as exc:
        click.echo(f"Invalid findings data: {exc}", err=True)
        sys.exit(2)

    if fmt == "md":
        output = generate_markdown(findings)
    else:
        output = generate_json(findings)

    if output_file:
        with open(output_file, "w") as fh:
            fh.write(output)
        click.echo(f"Wrote report to {output_file}")
    else:
        click.echo(output)

    above = findings_above_threshold(findings, threshold)
    if above:
        sys.exit(1)


@main.group()
def doctor() -> None:
    """Run scan + analyze + report in one step."""


@doctor.command(name="aws")
@click.option("--profile", default=None, help="AWS profile name.")
@click.option("--regions", default=None, help="Comma-separated AWS regions.")
@click.option("--out", "output_file", default=None, type=click.Path())
@click.option("--format", "fmt", default="md", type=click.Choice(["md", "json"]))
@click.option(
    "--threshold",
    default="low",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
)
@click.option("--cloudtrail", is_flag=True, default=False)
def doctor_aws(
    profile: Optional[str],
    regions: Optional[str],
    output_file: Optional[str],
    fmt: str,
    threshold: str,
    cloudtrail: bool,
) -> None:
    """Scan AWS, analyze, and report."""
    from seclife.engine import analyze
    from seclife.report import (
        findings_above_threshold,
        generate_json,
        generate_markdown,
    )
    from seclife.scanner_aws import scan_aws as do_scan

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")

    try:
        region_list = [r.strip() for r in regions.split(",")] if regions else None
        items = do_scan(profile=profile, regions=region_list)

        if cloudtrail and items:
            from seclife.collector_cloudtrail import collect_cloudtrail_signals
            from seclife.scanner_aws import _build_session

            session = _build_session(profile)
            scan_regions = region_list or [session.region_name or "us-east-1"]
            items = collect_cloudtrail_signals(session, items, scan_regions)

        click.echo(f"Scanned {len(items)} secret(s).", err=True)
        findings = analyze(items)
        click.echo(f"Found {len(findings)} finding(s).", err=True)
    except Exception as exc:
        click.echo(f"Runtime error: {exc}", err=True)
        sys.exit(2)

    report = generate_markdown(findings) if fmt == "md" else generate_json(findings)

    if output_file:
        with open(output_file, "w") as fh:
            fh.write(report)
        click.echo(f"Wrote report to {output_file}", err=True)
    else:
        click.echo(report)

    if findings_above_threshold(findings, threshold):
        sys.exit(1)


@doctor.command(name="github")
@click.option("--org", required=True, help="GitHub organization name.")
@click.option("--repos", default=None, help="Comma-separated repos.")
@click.option("--out", "output_file", default=None, type=click.Path())
@click.option("--format", "fmt", default="md", type=click.Choice(["md", "json"]))
@click.option(
    "--threshold",
    default="low",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
)
@click.option("--workflow-scan", is_flag=True, default=False)
def doctor_github(
    org: str,
    repos: Optional[str],
    output_file: Optional[str],
    fmt: str,
    threshold: str,
    workflow_scan: bool,
) -> None:
    """Scan GitHub, analyze, and report."""
    import os

    from seclife.engine import analyze
    from seclife.report import (
        findings_above_threshold,
        generate_json,
        generate_markdown,
    )
    from seclife.scanner_github import GitHubClient
    from seclife.scanner_github import scan_github as do_scan

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")

    try:
        repo_list = [r.strip() for r in repos.split(",")] if repos else None
        items = do_scan(org=org, repos=repo_list)

        if workflow_scan and items:
            from seclife.collector_github_workflows import collect_workflow_signals

            token = os.environ.get("GITHUB_TOKEN", "")
            if token:
                client = GitHubClient(token)
                scan_repos = repo_list
                if scan_repos is None:
                    scan_repos = list(
                        {
                            i.github_metadata.repo
                            for i in items
                            if i.github_metadata and i.github_metadata.repo
                        }
                    )
                if scan_repos:
                    items = collect_workflow_signals(client, items, org, scan_repos)

        click.echo(f"Scanned {len(items)} secret(s).", err=True)
        findings = analyze(items)
        click.echo(f"Found {len(findings)} finding(s).", err=True)
    except Exception as exc:
        click.echo(f"Runtime error: {exc}", err=True)
        sys.exit(2)

    report = generate_markdown(findings) if fmt == "md" else generate_json(findings)

    if output_file:
        with open(output_file, "w") as fh:
            fh.write(report)
        click.echo(f"Wrote report to {output_file}", err=True)
    else:
        click.echo(report)

    if findings_above_threshold(findings, threshold):
        sys.exit(1)
