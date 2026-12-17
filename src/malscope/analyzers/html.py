"""``html`` analyzer: stdlib ``html.parser`` (never rendered, no network; HTM-*).

Offsets are character offsets into the decoded text. Large literals are
quoted JS strings, attribute values and text runs of at least 10 KB.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Final

from malscope.analyzers._common import parse_guard
from malscope.analyzers._register import register
from malscope.analyzers.base import AnalyzerInput, AnalyzerSpec
from malscope.analyzers.text import decode_full_text
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import HTML
from malscope.core.parsed import HtmlModel

__all__ = ["analyze_html"]

_LARGE = 10 * 1024
_JS_STRING = re.compile(r"""(["'`])((?:\\.|(?!\1)[^\\\n]){10240,})\1""")
_MAX_ITEMS = 10_000
#: Tags/attributes that navigate to or download a resource (HTM-009, ANL-08).
_NAV_ATTRS: Final = {
    "a": ("href",),
    "area": ("href",),
    "form": ("action",),
    "iframe": ("src",),
    "embed": ("src",),
    "object": ("data",),
}
_HIDDEN = re.compile(r"display\s{0,4}:\s{0,4}none|visibility\s{0,4}:\s{0,4}hidden", re.IGNORECASE)


class _Collector(HTMLParser):
    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=True)
        self.line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.title: str | None = None
        self.in_title = False
        self.script_start: int | None = None
        self.script_parts: list[str] = []
        self.scripts: list[tuple[int, str]] = []
        self.forms: list[list[object]] = []
        self.meta_refresh: list[str] = []
        self.links: list[str] = []
        self.nav_links: list[tuple[str, str, bool]] = []
        self.handlers: list[str] = []
        self.large: list[tuple[int, int]] = []
        self.iframes: list[tuple[str, bool]] = []
        self.script_srcs: list[str] = []
        self.downloads: list[tuple[str, str]] = []
        self.hta: dict[str, str] = {}
        self.root: str | None = None

    def _offset(self) -> int:
        line, col = self.getpos()
        return self.line_starts[min(line - 1, len(self.line_starts) - 1)] + col

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:  # noqa: C901
        """Collect structure from one start tag."""
        a = {k.lower(): v or "" for k, v in attrs}
        self.root = self.root or tag
        off = self._offset()
        for k, v in a.items():
            if k.startswith("on") and len(self.handlers) < _MAX_ITEMS:
                self.handlers.append(f"{tag} {k}={v[:512]}")
            if (
                k in ("href", "src", "action", "xlink:href", "data")
                and v
                and len(self.links) < _MAX_ITEMS
            ):
                self.links.append(v)
            if len(v) >= _LARGE:
                self.large.append((off, len(v)))
        nav = _NAV_ATTRS.get(tag)
        if nav is not None and len(self.nav_links) < _MAX_ITEMS:
            for attr in nav:
                if a.get(attr):
                    self.nav_links.append((tag, a[attr], "download" in a))
        if tag == "title":
            self.in_title = True
        elif tag == "script":
            self.script_start = off
            self.script_parts = []
            if a.get("src"):
                self.script_srcs.append(a["src"])
        elif tag == "form":
            self.forms.append([a.get("action"), False])
        elif tag == "input" and a.get("type", "").lower() == "password":
            if self.forms:
                self.forms[-1][1] = True
            else:
                self.forms.append([None, True])
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh.append(a.get("content", ""))
        elif tag == "iframe":
            hidden = (
                a.get("width") == "0"
                or a.get("height") == "0"
                or bool(_HIDDEN.search(a.get("style", "")))
            )
            self.iframes.append((a.get("src", ""), hidden))
        elif tag == "a" and "download" in a:
            self.downloads.append((a.get("href", ""), a.get("download", "")))
        elif tag == "hta:application":
            self.hta = {k: v for k, v in a.items()}

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Self-closing tags are handled like start tags."""
        self.handle_starttag(tag, attrs)
        if tag == "script":
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        """Close title/script collection."""
        if tag == "title":
            self.in_title = False
        elif tag == "script" and self.script_start is not None:
            text = "".join(self.script_parts)
            if text.strip() and len(self.scripts) < _MAX_ITEMS:
                self.scripts.append((self.script_start, text))
            self.script_start = None

    def handle_data(self, data: str) -> None:
        """Collect title/script text and large text runs."""
        if self.in_title:
            self.title = ((self.title or "") + data).strip()[:1024]
        if self.script_start is not None:
            self.script_parts.append(data)
        elif len(data) >= _LARGE:
            self.large.append((self._offset(), len(data)))


def analyze_html(inp: AnalyzerInput) -> HtmlModel:
    """Produce the :class:`HtmlModel` for HTML, SVG and HTA."""
    with parse_guard("html"):
        text, _enc, _trunc = decode_full_text(inp.data)
        col = _Collector(text)
        col.feed(text)
        col.close()
        inp.budget.check()
        large = list(col.large)
        for start, script in col.scripts:
            large += [(start + m.start(), len(m.group(2))) for m in _JS_STRING.finditer(script)]
        return HtmlModel(
            title=col.title,
            scripts=tuple(col.scripts),
            forms=tuple((f[0] if isinstance(f[0], str) else None, bool(f[1])) for f in col.forms),
            meta_refresh=tuple(col.meta_refresh),
            links=tuple(col.links),
            nav_links=tuple(col.nav_links),
            event_handlers=tuple(col.handlers),
            large_literals=tuple(sorted(set(large))),
            iframes=tuple(col.iframes),
            script_sources=tuple(col.script_srcs),
            downloads=tuple(col.downloads),
            hta_attributes=col.hta,
            root_tag=col.root,
        )


register(
    "html",
    AnalyzerSpec(
        key=HTML, applies_to=frozenset({FileType.HTML, FileType.SVG, FileType.HTA}), fn=analyze_html
    ),
)
