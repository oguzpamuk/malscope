"""malscope.reporting package (WP-5).

Importing the package registers the built-in reporters in
:data:`malscope.reporting.base.REPORTERS` under ``console``, ``json``, ``md``
and ``html`` (instances with default options; the CLI builds configured ones).
"""

from __future__ import annotations

from malscope.reporting import console, html, json_report, markdown  # noqa: F401 - registration

__all__: list[str] = []
