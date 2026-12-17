"""Config loader: precedence, strict validation, secret guard (FR-44..47, ADR-09)."""

from __future__ import annotations

import pytest

from malscope.config.loader import build_config, default_document, load_config, merge_documents
from malscope.config.schema import MalscopeConfig
from malscope.core.errors import ConfigError


def _load(tmp_path, **kw):
    kw.setdefault("environ", {})
    kw.setdefault("use_user_config", False)
    return load_config(**kw)


def test_defaults_equal_dataclass_defaults_and_ai_enabled(tmp_path):
    lc = _load(tmp_path)
    assert lc.config == MalscopeConfig()
    assert lc.config.ai.enabled is True and lc.sources == ("defaults",)
    assert len(lc.sha256) == 64


def test_precedence_user_file_env_cli(tmp_path):
    user = tmp_path / "user.toml"
    user.write_text(
        '[limits]\nmax_depth = 3\nroot_timeout_s = 50\n[checks]\ndisable = ["GEN-006"]\n'
    )
    explicit = tmp_path / "x.toml"
    explicit.write_text("[limits]\nmax_depth = 4\n")
    lc = load_config(
        config_file=explicit,
        environ={"MALSCOPE_NO_AI": "1"},
        user_config=user,
        cli_overrides={"limits": {"max_depth": 5}},
    )
    c = lc.config
    assert (c.limits.max_depth, c.limits.root_timeout_s) == (5, 50)
    assert c.disable == ("GEN-006",) and c.ai.enabled is False
    assert lc.sources[-1] == "cli" and "env" in lc.sources


def test_config_env_var_and_offline(tmp_path):
    f = tmp_path / "c.toml"
    f.write_text('[report]\nformats = ["json"]\n')
    lc = _load(
        tmp_path,
        environ={
            "MALSCOPE_CONFIG": str(f),
            "MALSCOPE_OFFLINE": "yes",
            "MALSCOPE_LOG_FORMAT": "json",
        },
    )
    assert lc.config.report.formats == ("json",)
    assert lc.offline and lc.config.ai.enabled is False and lc.log_format == "json"


@pytest.mark.parametrize(
    "text",
    [
        "[ai]\napi_key = 'sk-ant-123'\n",
        "[limits]\nunknown = 1\n",
        "[nope]\nx = 1\n",
        "[limits]\nmax_depth = 'deep'\n",
        "[limits]\nmax_depth = true\n",
        "[limits]\ncheck_timeout_s = 0\n",
        "[ai]\nmin_severity = 'huge'\n",
        "[ai]\ntemperature = 0.2\n",
        "[report]\nformats = ['pdf']\n",
        "[checks.severity]\n'GEN-006' = 'severe'\n",
        "[checks.params.'bad id']\nx = 1\n",
        "[checks.params.'PE-003']\n'Bad' = 1\n",
        "[scoring]\npolicy_profile = 'lax'\n",
        "[scoring.check_points]\n'PE-010' = 500\n",
        "[checks]\ndisable = ['rm -rf']\n",
        "[plugins]\nallow = ['../evil']\n",
        "[checks]\narchive_passwords = " + str([f"p{i}" for i in range(11)]) + "\n",
        "not = [valid",
    ],
)
def test_invalid_configs_raise_config_error(tmp_path, text):
    f = tmp_path / "bad.toml"
    f.write_text(text)
    with pytest.raises(ConfigError) as info:
        _load(tmp_path, config_file=f)
    assert "sk-ant-123" not in str(info.value)  # key names only, never values


def test_valid_tables(tmp_path):
    f = tmp_path / "ok.toml"
    f.write_text(
        "[checks.params.'PE-003']\nmin_entropy = 7.2\nnames = ['a']\n"
        "[checks.severity]\n'GEN-006' = 'info'\n"
        "[scoring]\npolicy_profile = 'strict'\nweights_file = ''\n"
        "[scoring.check_points]\n'PE-010' = 20\n"
        "[paths]\ntemp_root = ''\n[ioc]\nallowlist = ['corp.example']\n"
    )
    c = _load(tmp_path, config_file=f).config
    assert c.check_params == {"PE-003": {"min_entropy": 7.2, "names": ["a"]}}
    assert c.severity_overrides == {"GEN-006": "info"} and c.score_overrides == {"PE-010": 20.0}
    assert c.policy_profile == "strict" and c.weights_file is None and c.temp_root is None
    assert c.ioc_allowlist == ("corp.example",)


def test_missing_explicit_file_and_writable_warning(tmp_path):
    with pytest.raises(ConfigError):
        _load(tmp_path, config_file=tmp_path / "missing.toml")
    f = tmp_path / "w.toml"
    f.write_text("")
    f.chmod(0o666)
    assert any("writable" in w for w in _load(tmp_path, config_file=f).warnings)


def test_cli_override_secret_rejected(tmp_path):
    with pytest.raises(ConfigError):
        _load(tmp_path, cli_overrides={"ai": {"x_api_key": "v"}})


def test_scanned_dir_config_not_autoloaded(tmp_path, monkeypatch):
    """ST-56: a malscope config in the CWD/scanned dir is never loaded."""
    (tmp_path / "config.toml").write_text("[limits]\nmax_depth = 1\n")
    (tmp_path / "malscope.toml").write_text("[limits]\nmax_depth = 1\n")
    monkeypatch.chdir(tmp_path)
    assert _load(tmp_path).config.limits.max_depth == 8


def test_merge_and_build_helpers():
    merged = merge_documents({"a": {"b": 1, "c": [1]}}, {"a": {"c": [2]}})
    assert merged == {"a": {"b": 1, "c": [2]}}
    assert build_config(default_document()) == MalscopeConfig()
