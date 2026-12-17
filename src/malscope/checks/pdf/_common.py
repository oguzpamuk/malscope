"""PDF family helpers."""

from __future__ import annotations

from malscope.core.enums import LocationKind
from malscope.core.models import Location
from malscope.core.parsed import PdfModel, PdfObject


def kc(pdf: PdfModel, name: str) -> int:
    """Keyword count tolerant of keys stored with or without the leading slash."""
    bare = name.lstrip("/")
    return pdf.keyword_counts.get("/" + bare, 0) or pdf.keyword_counts.get(bare, 0)


def objects_with(pdf: PdfModel, name: str) -> list[PdfObject]:
    """Objects whose normalised names include ``name``."""
    return [o for o in pdf.objects if name in o.names]


def obj_loc(obj: PdfObject) -> Location:
    """Location of an indirect object."""
    return Location(kind=LocationKind.PDF_OBJECT, object_id=obj.obj_id, offset=obj.offset)
