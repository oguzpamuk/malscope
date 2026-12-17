"""Model-level tests for WIN-001..004."""

from __future__ import annotations

from tests.checks.scr._wp4 import check_outcome, text_ctx

from malscope.checks.win import (
    win_001_url_shortcut_target as w1,
)
from malscope.checks.win import (
    win_002_iconfile_unc as w2,
)
from malscope.checks.win import (
    win_003_library_remote as w3,
)
from malscope.checks.win import (
    win_004_msc_script as w4,
)
from malscope.core.enums import Severity as Sev
from malscope.core.filetypes import FileType as T


def test_win001() -> None:
    url = "[InternetShortcut]\nURL=file://203.0.113.10@SSL/DavWWWRoot/x.exe\n"
    check_outcome(w1.win_url_shortcut_target, text_ctx(T.URL, url), Sev.HIGH)
    check_outcome(
        w1.win_url_shortcut_target,
        text_ctx(T.URL, "[InternetShortcut]\nURL=search-ms:query=x\n"),
        Sev.MEDIUM,
    )
    check_outcome(
        w1.win_url_shortcut_target,
        text_ctx(T.URL, "[InternetShortcut]\nURL=https://example.invalid/\n"),
        None,
    )
    check_outcome(
        w1.win_url_shortcut_target,
        text_ctx(T.URL, "[Other]\nURL=file://203.0.113.10/x.exe\n"),
        None,
    )


def test_win002() -> None:
    check_outcome(
        w2.win_iconfile_unc,
        text_ctx(T.SCF, "[Shell]\nIconFile=\\\\203.0.113.10\\share\\x.ico\n"),
        Sev.HIGH,
    )
    check_outcome(
        w2.win_iconfile_unc,
        text_ctx(T.URL, "[InternetShortcut]\nIconFile=\\\\fileserver\\i.ico\n"),
        None,
    )
    check_outcome(
        w2.win_iconfile_unc, text_ctx(T.URL, "[InternetShortcut]\nIconFile=C:\\i.ico\n"), None
    )


def test_win003() -> None:
    lib = (
        "<libraryDescription><simpleLocation><url>\\\\203.0.113.10@SSL\\DavWWWRoot</url>"
        "</simpleLocation></libraryDescription>"
    )
    check_outcome(w3.win_library_remote, text_ctx(T.LIBRARY_MS, lib), Sev.HIGH)
    check_outcome(w3.win_library_remote, text_ctx(T.LIBRARY_MS, "<url>C:\\Users\\x</url>"), None)


def test_win004() -> None:
    grim = (
        "<MMC_ConsoleFile><StringTable>res://apds.dll/redirect.html</StringTable></MMC_ConsoleFile>"
    )
    check_outcome(w4.win_msc_script, text_ctx(T.MSC, grim), Sev.CRITICAL)
    script = "<MMC_ConsoleFile><StringTable>javascript:x</StringTable></MMC_ConsoleFile>"
    check_outcome(w4.win_msc_script, text_ctx(T.MSC, script), Sev.HIGH)
    check_outcome(
        w4.win_msc_script,
        text_ctx(T.MSC, "<MMC_ConsoleFile><StringTable>ok</StringTable></MMC_ConsoleFile>"),
        None,
    )
