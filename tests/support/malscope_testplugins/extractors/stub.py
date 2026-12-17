"""CONT container extractor registered in the real ``EXTRACTORS`` registry."""

from __future__ import annotations

import time
from collections.abc import Iterator

from malscope.core.enums import LocationKind
from malscope.core.filetypes import FileType
from malscope.core.models import ExtractionRecord, LimitEvent, Location
from malscope.extractors.base import EXTRACTORS, ChildCandidate, ExtractInput, ExtractorSpec
from malscope.safety.text import display_name
from malscope_testplugins import parse_container


def extract_cont(inp: ExtractInput) -> Iterator[ChildCandidate | LimitEvent]:
    """Yield container entries; ``!hang`` entry sleeps."""
    data = inp.data.read(0, inp.data.size)
    for index, (name, payload) in enumerate(parse_container(data)):
        if name == "!hang":
            time.sleep(3600)
        inp.budget.consume(len(payload))
        yield ChildCandidate(
            record=ExtractionRecord(
                extractor="cont",
                extractor_version="1.0.0",
                location=Location(kind=LocationKind.ARCHIVE_ENTRY, path=name, offset=index),
            ),
            name_display=display_name(name),
            data=payload,
        )


EXTRACTORS.add(
    "cont",
    ExtractorSpec(
        name="cont", version="1.0.0", applies_to=frozenset({FileType.ZIP}), fn=extract_cont
    ),
)
