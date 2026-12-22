"""argparse tree of the ``malscope`` command (05_ARCHITECTURE §15)."""

from __future__ import annotations

import argparse
import sys
from typing import Final

from malscope import CATALOG_VERSION, __version__
from malscope.config.schema import TLP_LEVELS
from malscope.core.enums import ExitCode

__all__ = ["build_parser", "dispatch"]

SEVERITIES: Final = ("info", "low", "medium", "high", "critical")
FAIL_ON: Final = ("low", "medium", "high", "critical")
_EPILOG: Final = (
    "Exit codes: 0 ok · 1 internal error · 2 usage/configuration error · "
    "3 at least one target could not be analysed · 10 --fail-on threshold reached · "
    "130 cancelled."
)


def _scan_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p = sub.add_parser(
        "scan",
        help="statically analyse files or directories (samples are never executed)",
        description="Statically analyses targets; prints a console summary and writes the "
        "requested reports.",
        epilog=_EPILOG,
    )
    p.add_argument("paths", nargs="+", metavar="PATH", help="file or directory to scan")
    out = p.add_argument_group("output")
    for flag, name in (("--json", "JSON"), ("--md", "Markdown"), ("--html", "HTML")):
        out.add_argument(
            flag,
            nargs="?",
            const="",
            default=None,
            metavar="OUT",
            help=f"{name} report: a file path for one target, a directory for several; "
            "without a path, --out-dir/<sha256> is used",
        )
    out.add_argument(
        "-o",
        "--out-dir",
        metavar="DIR",
        help="default report directory (report.out_dir; default ./malscope-reports, "
        "relative to the working directory)",
    )
    out.add_argument("--min-severity", choices=SEVERITIES, help="display filter only")
    out.add_argument("-q", "--quiet", action="store_true", help="do not print the console summary")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    out.add_argument("--all-findings", action="store_true", help="show all findings on the console")
    ai = p.add_argument_group("AI scoring (ADR-04)")
    excl = ai.add_mutually_exclusive_group()
    excl.add_argument("--no-ai", action="store_true", help="do not use AI (deterministic score)")
    excl.add_argument(
        "--ai",
        action="store_true",
        help="enable AI even if disabled in config (a key is still required)",
    )
    ai.add_argument(
        "--offline",
        action="store_true",
        help="disable all network access (AI and threat-intelligence lookups)",
    )
    ai.add_argument("--ai-provider", choices=("anthropic", "mock"), help="override the provider")
    ai.add_argument(
        "--debug-ai-payload",
        metavar="FILE",
        help="write the masked summary sent to the AI to a 0600 file",
    )
    ti = p.add_argument_group("threat intelligence (passive lookups of important IOCs)")
    ti.add_argument(
        "--no-intel",
        action="store_true",
        help="do not look up hashes/URLs/domains/IPs at VirusTotal, abuse.ch or AbuseIPDB",
    )
    lim = p.add_argument_group("limits and checks")
    lim.add_argument("-c", "--config", metavar="FILE", help="TOML configuration file")
    lim.add_argument(
        "--max-depth",
        type=int,
        metavar="N",
        help="nested extraction depth limit (limits.max_depth, default 8)",
    )
    lim.add_argument(
        "--max-file-size",
        metavar="SIZE",
        help="root file size limit, e.g. 512MB, 10k (limits.max_root_size)",
    )
    lim.add_argument(
        "--timeout", type=int, metavar="SEC", help="timeout per root file (limits.root_timeout_s)"
    )
    lim.add_argument(
        "--max-files",
        type=int,
        metavar="N",
        help="maximum number of files to scan; beyond it listing stops with a warning "
        "(limits.max_files_per_scan)",
    )
    lim.add_argument(
        "--enable",
        action="append",
        default=[],
        metavar="GLOB",
        help="run only matching checks (ID/slug glob, repeatable)",
    )
    lim.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="GLOB",
        help="disable matching checks -> skipped:disabled_by_config (repeatable)",
    )
    lim.add_argument(
        "--yara-rules",
        action="append",
        default=[],
        metavar="DIR",
        help="YARA rules directory (repeatable; needs yara-python)",
    )
    lim.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        help="exit 10 if at least one unsuppressed finding is at or above this severity",
    )
    lim.add_argument(
        "--keep-extracted",
        metavar="DIR",
        help="keep extracted children (not supported in this version; prints a warning)",
    )
    lim.add_argument(
        "--jobs",
        type=int,
        default=1,
        metavar="N",
        help="number of files scanned in parallel (default 1)",
    )
    lim.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="follow symbolic links (files and directories); default: skip and list",
    )
    lim.add_argument(
        "--tlp",
        choices=TLP_LEVELS,
        help="TLP label of the case (default: [report] tlp = amber); red: AI is never called, "
        "amber+strict/red: no hashes are sent to the AI; written into reports",
    )
    lim.add_argument(
        "--allow-root",
        action="store_true",
        help="silence the running-as-root warning (not recommended; SEC-06)",
    )
    log = p.add_argument_group("log")
    log.add_argument("-v", "--verbose", action="count", default=0, help="-v INFO, -vv DEBUG")
    log.add_argument(
        "--log-format", choices=("text", "json"), help="log format (MALSCOPE_LOG_FORMAT)"
    )


def build_parser() -> argparse.ArgumentParser:
    """Return the top-level parser."""
    parser = argparse.ArgumentParser(
        prog="malscope",
        description="Static malware analysis pipeline: findings, check counts, "
        "deterministic and AI-assisted risk score. Samples are never executed.",
        epilog=_EPILOG,
    )
    parser.add_argument(
        "--version", action="version", version=f"malscope {__version__} (catalog {CATALOG_VERSION})"
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    _scan_parser(sub)
    checks = sub.add_parser("checks", help="list/show registered checks")
    csub = checks.add_subparsers(dest="checks_command", metavar="SUBCOMMAND")
    lst = csub.add_parser("list", help="list registered checks")
    lst.add_argument(
        "--type", metavar="TYPE", help="checks applicable to a real file type (e.g. pe_exe)"
    )
    lst.add_argument("--family", metavar="FAM", help="family (e.g. PE, SCR)")
    lst.add_argument("--severity", choices=SEVERITIES, help="default severity")
    lst.add_argument("--all", action="store_true", help="also show next-phase checks")
    lst.add_argument("--format", choices=("table", "json"), default="table")
    show = csub.add_parser("show", help="details of one check")
    show.add_argument("check", metavar="CHECK_ID_OR_SLUG")
    show.add_argument("--format", choices=("text", "json"), default="text")
    auth = sub.add_parser(
        "auth", help="store, show or remove API keys (hidden input, OS credential store)"
    )
    asub = auth.add_subparsers(dest="auth_command", metavar="SUBCOMMAND")
    providers = ("ai", "virustotal", "abusech", "abuseipdb")
    for name, text in (
        ("login", "ask for a key with hidden input and store it securely"),
        ("logout", "delete a stored key"),
    ):
        ap = asub.add_parser(name, help=text)
        ap.add_argument("--provider", choices=providers, default="ai", help="default: ai")
    asub.add_parser("status", help="where each key comes from (masked)")
    sub.add_parser("version", help="tool, catalog and optional dependency status")
    cfg = sub.add_parser("config", help="show the effective configuration")
    cfg_sub = cfg.add_subparsers(dest="config_command", metavar="SUBCOMMAND")
    cshow = cfg_sub.add_parser(
        "show",
        help="show the effective configuration with its sources (API key only as set/unset)",
    )
    cshow.add_argument("-c", "--config", metavar="FILE", help="TOML configuration file")
    cshow.add_argument("--format", choices=("toml", "json"), default="toml")
    return parser


def dispatch(args: argparse.Namespace) -> int:
    """Run the selected command."""
    if args.command == "scan":
        from malscope.cli.commands.scan import run_scan

        return run_scan(args)
    if args.command == "checks":
        from malscope.cli.commands.checks import run_checks

        return run_checks(args)
    if args.command == "config":
        from malscope.cli.commands.config import run_config

        return run_config(args)
    if args.command == "auth":
        from malscope.cli.commands.auth import run_auth

        return run_auth(args)
    if args.command == "version":
        from malscope.cli.commands.version import run_version

        return run_version()
    build_parser().print_help(sys.stderr)
    return int(ExitCode.USAGE)
