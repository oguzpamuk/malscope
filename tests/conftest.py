"""Suite-wide isolation from the developer's own API keys.

``malscope auth login`` keeps keys in the OS keychain or a credentials file in
the user config directory. A scan reads them when no environment variable is
set, so without this fixture a test could pick up (and send) a real key.
"""

from __future__ import annotations

import pytest

from malscope import credentials


@pytest.fixture(autouse=True)
def _no_real_credential_store(monkeypatch: pytest.MonkeyPatch, tmp_path_factory) -> None:
    monkeypatch.setattr(credentials, "_keyring", lambda: None)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("xdg")))
