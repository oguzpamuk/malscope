"""IOC defanging for every human-readable output (SEC-55, CL G9, owner WP-5).

``defang`` makes URLs, e-mail addresses, IPv4 addresses and domain names
non-clickable: ``http`` -> ``hxxp``, ``https`` -> ``hxxps``, ``.`` -> ``[.]``
inside hosts, ``@`` -> ``[@]`` in e-mail addresses. ``refang`` reverses it.

Properties (tested): ``defang`` is idempotent, ``defang(refang(x)) ==
defang(x)`` for defanged input, and no ``http(s)://`` or bare ``host.tld``
survives. File names such as ``powershell.exe`` are not treated as domains.
"""

from __future__ import annotations

import re
from typing import Final

__all__ = ["FILE_EXTENSIONS", "defang", "refang"]

#: Last labels that are file extensions rather than TLDs (``a.exe`` is not a host).
#: ``com`` is deliberately absent: it is far more often a TLD than a DOS executable.
FILE_EXTENSIONS: Final = frozenset(
    {
        "exe", "dll", "sys", "scr", "cpl", "ocx", "drv", "bat", "cmd", "ps1", "psm1",
        "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sct", "lnk", "url", "txt", "log",
        "ini", "cfg", "dat", "bin", "tmp", "doc", "docx", "docm", "dot", "dotm", "xls", "xlsx",
        "xlsm", "xlsb", "xlam", "ppt", "pptx", "pptm", "rtf", "pdf", "one", "zip", "rar", "7z",
        "gz", "tar", "iso", "img", "vhd", "vhdx", "cab", "msi", "msc", "jar", "apk", "py",
        "php", "sh", "html", "htm", "svg", "xml", "json", "png", "jpg", "jpeg", "gif", "bmp",
        "ico", "lib", "obj", "pdb", "manifest", "config", "resx", "cs", "vb", "inf", "reg",
        "pyc", "elf", "so", "dylib", "md", "csv", "eml", "msg", "library-ms",
    }
)  # fmt: skip

_SCHEME_RE: Final = re.compile(r"(?i)\b(h)tt(ps?)(?=://)|\b(f)t(p)(?=://)")
_URL_HOST_RE: Final = re.compile(r"(?i)\b(hxxps?|fxp)://([^/\s?#'\"<>]+)")
# Bounded repetitions (RFC 5321 local part <= 64, <= 32 labels): linear time on
# ``a.a.a…`` input (SECBUG-15/7, was quadratic: 38 s on 64 KB).
_EMAIL_RE: Final = re.compile(
    r"(?i)(?<![a-z0-9._%+*-])([a-z0-9._%+*-]{1,64})@((?:[a-z0-9-]{1,63}\.){1,32}[a-z][a-z0-9-]{1,23})\b"
)
_IPV4_RE: Final = re.compile(r"(?<![\w.\[])((?:\d{1,3}\.){3}\d{1,3})(?![\w\]]|\.\d)")
_DOMAIN_RE: Final = re.compile(
    r"(?i)(?<![\w.@\[\\/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,32}"
    r"(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59}))(?![\w\]-]|\.[a-z0-9])"
)


def _dots(host: str) -> str:
    return host.replace("[.]", ".").replace(".", "[.]")


def _defang_url_host(match: re.Match[str]) -> str:
    return f"{match.group(1)}://{_dots(match.group(2))}"


def _defang_email(match: re.Match[str]) -> str:
    return f"{match.group(1)}[@]{_dots(match.group(2))}"


def _defang_ipv4(match: re.Match[str]) -> str:
    parts = match.group(1).split(".")
    if all(int(p) <= 255 for p in parts):
        return "[.]".join(parts)
    return match.group(1)


def _defang_domain(match: re.Match[str]) -> str:
    host = match.group(1)
    if host.rsplit(".", 1)[-1].lower() in FILE_EXTENSIONS:
        return host
    return _dots(host)


def _scheme(match: re.Match[str]) -> str:
    if match.group(1):
        return f"{match.group(1)}xx{match.group(2)}"
    return f"{match.group(3)}x{match.group(4)}"


def defang(text: str, *, bare_domains: bool = True) -> str:
    """Return ``text`` with URLs, e-mail addresses, IPv4 and domains defanged.

    ``bare_domains=False`` is the mode for file / artifact names and config
    keys (BUG-13): URLs, e-mail addresses and IPv4 addresses are still
    defanged, but a bare ``label.label`` token (``Module1.vba``, ``unc.scf``,
    ``ai.bogus``) is a name, not a host, and is left as is.
    """
    out = _SCHEME_RE.sub(_scheme, text)
    out = _URL_HOST_RE.sub(_defang_url_host, out)
    out = _EMAIL_RE.sub(_defang_email, out)
    out = _IPV4_RE.sub(_defang_ipv4, out)
    return _DOMAIN_RE.sub(_defang_domain, out) if bare_domains else out


def refang(text: str) -> str:
    """Reverse :func:`defang` (for machine use only; never render the result)."""
    out = text.replace("[.]", ".").replace("[@]", "@").replace("[://]", "://")
    out = re.sub(r"(?i)\bhxxp(s?)://", lambda m: f"http{m.group(1)}://", out)
    return re.sub(r"(?i)\bfxp://", "ftp://", out)
