"""Command line interface (WP-5, PRD FR-42/43, 05_ARCHITECTURE §15).

``malscope = malscope.cli:main`` (console script, SEC-32). :func:`main` never
raises: it returns the process exit code (:class:`~malscope.core.enums.ExitCode`).
"""

from __future__ import annotations

import sys
from collections.abc import Sequence

from malscope.core.enums import ExitCode

__all__ = ["main"]


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the exit code (0, 1, 2, 3, 10 or 130)."""
    from malscope.cli.app import build_parser, dispatch

    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:  # argparse: --help -> 0, usage error -> 2
        code = exc.code
        return int(code) if isinstance(code, int) else int(ExitCode.USAGE)
    try:
        return dispatch(args)
    except BrokenPipeError:  # e.g. `malscope checks list | head`
        return int(ExitCode.OK)
    except KeyboardInterrupt:
        print("malscope: cancelled by user", file=sys.stderr)
        return int(ExitCode.INTERRUPTED)
