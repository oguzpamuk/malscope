"""Model-level tests for the NET family (catalog 8.4)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from malscope.checks.net import (
    net_001_obfuscator as n001,
)
from malscope.checks.net import (
    net_002_reflective_load as n002,
)
from malscope.checks.net import (
    net_003_suspicious_resource as n003,
)
from malscope.checks.net import (
    net_004_pinvoke_native_api as n004,
)
from malscope.checks.net import (
    net_005_rat_family as n005,
)
from malscope.checks.net import (
    net_006_embedded_credentials as n006,
)
from malscope.checks.net import (
    net_007_nativeaot_bundle as n007,
)
from malscope.checks.str._common import secret_value
from malscope.checks.str._patterns import TELEGRAM_TOKEN
from malscope.core.check import CheckOutcome
from malscope.core.enums import CheckStatus, Severity
from malscope.core.filetypes import FileType
from malscope.core.modelkeys import DOTNET, PE
from malscope.core.parsed import DotnetModel, PeModel
from malscope.testing import make_check_context

F = FileType
HIT, PASSED = CheckStatus.HIT, CheckStatus.PASSED


def dn(**kw: Any) -> DotnetModel:
    base: dict[str, Any] = dict(
        runtime_version="v4.0.30319",
        type_refs=(),
        member_refs=(),
        user_strings=(),
        resources=(),
        pinvoke=(),
    )
    base.update(kw)
    return DotnetModel(**base)


def run(
    fn: Callable[..., CheckOutcome], model: DotnetModel, data: bytes = b"", **kw: Any
) -> CheckOutcome:
    spec = fn.__malscope_spec__  # type: ignore[attr-defined]
    return fn(
        make_check_context(
            F.DOTNET, data, models={DOTNET: model, **kw.pop("models", {})}, check_id=spec.id, **kw
        )
    )


def sev(out: CheckOutcome) -> Severity | None:
    return out.drafts[0].severity


def test_net001_markers_and_ratio() -> None:
    assert run(n001.net_obfuscator, dn(custom_attributes=("ConfusedByAttribute",))).status is HIT
    weird = tuple(f"ӋӉ{i}" for i in range(4)) + tuple(f"Name{i}" for i in range(6))
    assert run(n001.net_obfuscator, dn(method_defs=weird)).status is HIT  # 40 % >= 30 %
    few = tuple(f"Ӌ{i}" for i in range(2)) + tuple(f"Name{i}" for i in range(8))
    assert run(n001.net_obfuscator, dn(method_defs=few)).status is PASSED  # 20 %
    assert run(n001.net_obfuscator, dn(type_defs=("App.Program",))).status is PASSED


def test_net002_load_and_escalation() -> None:
    m = dn(member_refs=("System.Reflection.Assembly::Load",))
    assert sev(run(n002.net_reflective_load, m)) is None
    from tests.fixtures.builders.text import deterministic_bytes

    big = dn(member_refs=m.member_refs, resources=(("payload", 0, 40000),))
    assert sev(run(n002.net_reflective_load, big, deterministic_bytes(40000))) is Severity.HIGH
    emit_only = dn(type_refs=("System.Reflection.Emit.ILGenerator",))
    assert run(n002.net_reflective_load, emit_only).status is PASSED


def test_net003_resources() -> None:
    data = b"MZ" + b"\x00" * 100
    assert (
        sev(run(n003.net_suspicious_resource, dn(resources=(("x.bin", 0, 102),)), data))
        is Severity.HIGH
    )
    cost = run(
        n003.net_suspicious_resource, dn(resources=(("costura.lib.dll.compressed", 0, 102),)), data
    )
    assert cost.status is HIT and sev(cost) is None
    assert (
        run(n003.net_suspicious_resource, dn(resources=(("strings", 0, 102),)), b"A" * 102).status
        is PASSED
    )


def test_net004_pinvoke() -> None:
    inj = dn(
        pinvoke=tuple(
            ("kernel32.dll", f)
            for f in ("OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")
        )
    )
    assert sev(run(n004.net_pinvoke_native_api, inj)) is Severity.HIGH
    assert (
        sev(run(n004.net_pinvoke_native_api, dn(pinvoke=(("kernel32.dll", "VirtualAlloc"),))))
        is None
    )
    assert (
        run(n004.net_pinvoke_native_api, dn(pinvoke=(("user32.dll", "MessageBoxW"),))).status
        is PASSED
    )


def test_net005_families() -> None:
    assert run(n005.net_rat_family, dn(type_defs=("Quasar.Client.Program",))).status is HIT
    partial = dn(user_strings=("Stub.Settings", "Aes256"))
    assert run(n005.net_rat_family, partial).status is PASSED
    full = dn(user_strings=("Stub.Settings", "Aes256", "Por_ts"))
    assert run(n005.net_rat_family, full).status is HIT


def test_net006_smtp_and_token_alignment() -> None:
    refs = ("System.Net.Mail.SmtpClient::Send",)
    m = dn(
        member_refs=refs,
        user_strings=("smtp.example.invalid", "587", "user@example.invalid", "P4ss!word"),
    )
    out = run(n006.net_embedded_credentials, m)
    assert out.status is HIT and "password=<secret:9>" in [e.value for e in out.drafts[0].evidence]
    token = "123456789:AA" + "x" * 33
    t = run(n006.net_embedded_credentials, dn(member_refs=refs, user_strings=(token,)))
    assert t.drafts[0].evidence[0].value == secret_value(TELEGRAM_TOKEN.id, token)
    assert (
        run(n006.net_embedded_credentials, dn(user_strings=m.user_strings)).status is PASSED
    )  # no SmtpClient


def _pe(overlay_offset: int | None = None, overlay_size: int = 0) -> PeModel:
    return PeModel(
        0x14C,
        False,
        False,
        False,
        3,
        0,
        0x1000,
        0x400000,
        0,
        0,
        None,
        (),
        (),
        (),
        (),
        overlay_offset,
        overlay_size,
        False,
    )


def test_net007_bundle_and_aot() -> None:
    data = b"\x00" * 64 + n007.BUNDLE_SIGNATURE
    pe_model = _pe(overlay_offset=32, overlay_size=96)
    out = n007.net_nativeaot_bundle(
        make_check_context(F.PE_EXE, data, models={PE: pe_model}, check_id="NET-007")
    )
    assert out.status is HIT
    aot = n007.net_nativeaot_bundle(
        make_check_context(F.PE_EXE, b"xx RhpNewFast", models={PE: _pe()})
    )
    assert aot.status is HIT
    assert (
        n007.net_nativeaot_bundle(make_check_context(F.PE_EXE, b"plain", models={PE: _pe()})).status
        is PASSED
    )
