"""Old BULLA names accepted for one release after the rename to Huddlekey.

Byte-level labels such as "bulla/kdk/v1", "bulla-keyring/2" and the KMS encryption
context key "bulla" keep the old name on purpose: they are part of the sealed
format, and changing them would make existing vaults, shares and ledgers unreadable.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

OLD_ENV_PREFIX, NEW_ENV_PREFIX = "BULLA_", "HUDDLEKEY_"
OLD_HOME, NEW_HOME = ".bulla", ".huddlekey"
OLD_HEADER_PREFIX, NEW_HEADER_PREFIX = "x-bulla-", "x-huddlekey-"


def warn(msg: str) -> None:
    print(f"huddlekey: warning: {msg}", file=sys.stderr)


def getenv(name: str, env=None) -> str | None:
    """os.environ.get(name); for a HUDDLEKEY_* name, fall back to its BULLA_* name with a warning."""
    env = os.environ if env is None else env
    v = env.get(name)
    if v is None and name.startswith(NEW_ENV_PREFIX):
        old = OLD_ENV_PREFIX + name[len(NEW_ENV_PREFIX):]
        v = env.get(old)
        if v is not None:
            warn(f"{old} is deprecated and will be removed in the next release; use {name}")
    return v


def default_home(cwd: Path | None = None) -> Path:
    """./.huddlekey, or ./.bulla with a warning when only the old directory exists."""
    base = Path(cwd) if cwd else Path(".")
    new, old = base / NEW_HOME, base / OLD_HOME
    if not new.exists() and old.is_dir():
        warn(f"using {old}, the old default state directory; rename it to {NEW_HOME} "
             "(the old name is read for one more release)")
        return old if cwd else Path(OLD_HOME)
    return new if cwd else Path(NEW_HOME)


def gateway_headers(h: dict) -> dict:
    """Lower-cased headers where old X-Bulla-* names also fill the X-Huddlekey-* names.

    The request signature covers the values, not the header names, so either spelling verifies."""
    out = dict(h)
    for k, v in h.items():
        if k.startswith(OLD_HEADER_PREFIX):
            out.setdefault(NEW_HEADER_PREFIX + k[len(OLD_HEADER_PREFIX):], v)
    return out
