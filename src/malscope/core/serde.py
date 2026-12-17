"""Strict JSON (de)serialisation for frozen dataclasses.

This module is the only bridge across the worker -> orchestrator trust boundary
(TB2, SEC-04). It never uses pickle. Decoding is *strict*: unknown keys, missing
required keys, wrong types and out-of-set enum values raise :class:`SerdeError`.

Supported field types: ``str``, ``int``, ``float``, ``bool``, ``None``,
``StrEnum``/``IntEnum`` subclasses, nested dataclasses, ``tuple[X, ...]``,
``dict[str, X]`` and ``X | None`` unions of the above.
"""

from __future__ import annotations

import dataclasses
import json
import types
import typing
from enum import Enum
from functools import cache
from typing import Any, TypeVar, Union, get_args, get_origin

from malscope.core.errors import SerdeError

__all__ = ["dumps", "from_jsonable", "loads", "to_jsonable"]

T = TypeVar("T")

_MAX_DEPTH = 64


def to_jsonable(obj: Any) -> Any:
    """Convert a dataclass graph into JSON-compatible builtins.

    Enums become their ``value``; tuples become lists; dict keys must be ``str``.
    Fields whose name starts with ``_`` are skipped.

    Raises:
        SerdeError: For unsupported types (e.g. ``bytes``: never cross IPC raw).
    """
    if isinstance(obj, Enum):
        return obj.value
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {
            f.name: to_jsonable(getattr(obj, f.name))
            for f in dataclasses.fields(obj)
            if not f.name.startswith("_")
        }
    if isinstance(obj, (tuple, list)):
        return [to_jsonable(x) for x in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            if not isinstance(key, str):
                raise SerdeError(f"dict key must be str, got {type(key).__name__}")
            out[key] = to_jsonable(value)
        return out
    raise SerdeError(f"type not serialisable: {type(obj).__name__}")


def dumps(obj: Any, *, sort_keys: bool = True) -> str:
    """Serialise ``obj`` deterministically (``ensure_ascii=True``, sorted keys)."""
    return json.dumps(
        to_jsonable(obj), ensure_ascii=True, sort_keys=sort_keys, separators=(",", ":")
    )


def loads(cls: type[T], text: str | bytes, *, max_bytes: int | None = None) -> T:
    """Parse JSON ``text`` and strictly decode it into ``cls``.

    Args:
        cls: Target dataclass type.
        text: JSON document.
        max_bytes: Optional size ceiling checked before parsing (SEC-04).
    """
    if max_bytes is not None and len(text) > max_bytes:
        raise SerdeError(f"document exceeds {max_bytes} bytes")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise SerdeError(f"invalid JSON: {type(exc).__name__}") from exc
    return from_jsonable(cls, data)


def from_jsonable(cls: type[T], data: Any) -> T:
    """Strictly decode JSON builtins ``data`` into an instance of ``cls``."""
    return typing.cast(T, _decode(cls, data, "$", 0))


@cache
def _hints(cls: type) -> dict[str, Any]:
    return typing.get_type_hints(cls)


def _decode(tp: Any, data: Any, path: str, depth: int) -> Any:  # noqa: C901
    if depth > _MAX_DEPTH:
        raise SerdeError(f"{path}: nesting too deep")
    origin = get_origin(tp)
    if tp is Any:
        return data
    if origin in (Union, types.UnionType):
        args = get_args(tp)
        if data is None and type(None) in args:
            return None
        errors: list[str] = []
        for arg in args:
            if arg is type(None):
                continue
            try:
                return _decode(arg, data, path, depth + 1)
            except SerdeError as exc:
                errors.append(str(exc))
        raise SerdeError(f"{path}: no union member matched ({'; '.join(errors)})")
    if tp is type(None):
        if data is not None:
            raise SerdeError(f"{path}: expected null")
        return None
    if origin is tuple:
        args = get_args(tp)
        if not isinstance(data, list):
            raise SerdeError(f"{path}: expected array")
        if len(args) == 2 and args[1] is Ellipsis:
            return tuple(_decode(args[0], x, f"{path}[{i}]", depth + 1) for i, x in enumerate(data))
        if len(args) != len(data):
            raise SerdeError(f"{path}: expected {len(args)} items")
        return tuple(
            _decode(a, x, f"{path}[{i}]", depth + 1)
            for i, (a, x) in enumerate(zip(args, data, strict=True))
        )
    if origin is dict:
        key_t, val_t = get_args(tp)
        if key_t is not str or not isinstance(data, dict):
            raise SerdeError(f"{path}: expected object with string keys")
        return {k: _decode(val_t, v, f"{path}.{k}", depth + 1) for k, v in data.items()}
    if isinstance(tp, type) and issubclass(tp, Enum):
        try:
            return tp(data)
        except ValueError as exc:
            raise SerdeError(f"{path}: invalid {tp.__name__} value") from exc
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        return _decode_dataclass(tp, data, path, depth)
    if tp is bool:
        if not isinstance(data, bool):
            raise SerdeError(f"{path}: expected bool")
        return data
    if tp is int:
        if isinstance(data, bool) or not isinstance(data, int):
            raise SerdeError(f"{path}: expected int")
        return data
    if tp is float:
        if isinstance(data, bool) or not isinstance(data, (int, float)):
            raise SerdeError(f"{path}: expected number")
        return float(data)
    if tp is str:
        if not isinstance(data, str):
            raise SerdeError(f"{path}: expected string")
        return data
    raise SerdeError(f"{path}: unsupported type {tp!r}")


def _decode_dataclass(tp: type, data: Any, path: str, depth: int) -> Any:
    if not isinstance(data, dict):
        raise SerdeError(f"{path}: expected object for {tp.__name__}")
    hints = _hints(tp)
    fields = {f.name: f for f in dataclasses.fields(tp) if not f.name.startswith("_")}
    unknown = set(data) - set(fields)
    if unknown:
        raise SerdeError(f"{path}: unknown keys {sorted(unknown)}")
    kwargs: dict[str, Any] = {}
    for name, field in fields.items():
        if name in data:
            kwargs[name] = _decode(hints[name], data[name], f"{path}.{name}", depth + 1)
        elif field.default is dataclasses.MISSING and field.default_factory is dataclasses.MISSING:
            raise SerdeError(f"{path}: missing key {name!r}")
    try:
        return tp(**kwargs)
    except (TypeError, ValueError) as exc:
        raise SerdeError(f"{path}: {exc}") from exc
