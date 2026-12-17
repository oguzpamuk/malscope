"""Exception hierarchy used across malscope.

Rule: exceptions never carry raw sample bytes. Messages that may contain
sample-derived text must be passed through ``safety.text.for_log`` before they
are logged or reported (SEC-52, SEC-71).
"""

from __future__ import annotations

from malscope.core.enums import LimitName, SkipReason

__all__ = [
    "BudgetExceeded",
    "CheckDefinitionError",
    "ConfigError",
    "DependencyMissing",
    "EncryptedContent",
    "IPCValidationError",
    "MalscopeError",
    "ModelUnavailable",
    "ParseFailed",
    "RegistryError",
    "SerdeError",
    "SkipCheck",
]


class MalscopeError(Exception):
    """Base class of every malscope-specific exception."""


class ConfigError(MalscopeError):
    """Invalid configuration; the CLI maps it to exit code 2 (FR-47)."""


class RegistryError(MalscopeError):
    """Duplicate or unknown registry entry."""


class CheckDefinitionError(RegistryError):
    """A check specification violates the catalog contract (id format, fields)."""


class SerdeError(MalscopeError):
    """A JSON document does not match the expected dataclass schema."""


class IPCValidationError(SerdeError):
    """A worker message failed size or schema validation (SEC-04, TB2)."""


class BudgetExceeded(MalscopeError):
    """A resource limit or deadline was hit while processing sample data.

    Args:
        limit: Which limit was exceeded.
        detail: Short, sample-free description (thresholds and observed values).
    """

    def __init__(self, limit: LimitName, detail: str = "") -> None:
        super().__init__(f"{limit.value}: {detail}" if detail else limit.value)
        self.limit = limit
        self.detail = detail


class SkipCheck(MalscopeError):
    """Raised inside ``Check.run`` to request a ``skipped`` status.

    Prefer returning ``CheckOutcome.skipped(...)``; this exception exists for
    deep helper functions that cannot return an outcome directly.
    """

    def __init__(self, reason: SkipReason, detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
        self.reason = reason
        self.detail = detail


class ModelUnavailable(MalscopeError):
    """A parsed model requested through ``CheckContext.model`` is unavailable."""

    skip_reason: SkipReason = SkipReason.PARSE_FAILED

    def __init__(self, model_name: str, detail: str = "") -> None:
        super().__init__(f"{model_name}: {detail}" if detail else model_name)
        self.model_name = model_name
        self.detail = detail


class ParseFailed(ModelUnavailable):
    """The analyzer for the model raised or rejected the input (FR-22)."""

    skip_reason = SkipReason.PARSE_FAILED


class DependencyMissing(ModelUnavailable):
    """The analyzer needs an optional package that is not installed (ADR-10)."""

    skip_reason = SkipReason.MISSING_DEPENDENCY

    def __init__(self, model_name: str, package: str) -> None:
        super().__init__(model_name, f"missing package {package}")
        self.package = package


class EncryptedContent(ModelUnavailable):
    """Content is encrypted and no configured password worked (FR-14)."""

    skip_reason = SkipReason.ENCRYPTED
