"""Where the SNMP credentials live, and how they must not leak.

A community string or an SNMPv3 passphrase is a shared password. It does not
belong in the inventory CSV, in a commit, in a chat message or in a log line.
This module is the only place that reads them:

  * from a local file named by SWHEALTH_CREDENTIALS (default ./snmp-credentials.json)
  * or from environment variables, SWH_<SWITCH>_USERNAME and friends

and it refuses to run when the file looks like it has been committed, or when a
passphrase is still a placeholder.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_FILENAME = "snmp-credentials.json"
ENV_PATH = "SWHEALTH_CREDENTIALS"
ENV_PREFIX = "SWH_"

SECURITY_LEVELS = ("authPriv", "authNoPriv", "noAuthNoPriv", "v2c")
AUTH_PROTOCOLS = ("sha256", "sha1", "md5")
PRIV_PROTOCOLS = ("aes128", "none")

# Values that mean "nobody has set this yet". A run with one of these stops.
PLACEHOLDERS = {
    "", "change-me", "change-me-too", "<set me>", "<set-me>", "changeme", "todo",
    "xxx", "password", "secret", "your-passphrase", "replace-me",
}

PASSPHRASE_FIELDS = ("auth_passphrase", "priv_passphrase", "auth_key", "priv_key")
SECRET_COLUMNS = ("community", "auth_passphrase", "priv_passphrase", "auth_key",
                  "priv_key", "password", "passphrase", "snmp_community")


class CredentialError(Exception):
    """The credentials are missing, unsafe, or still placeholders."""


@dataclass
class Credentials:
    """One switch's credentials. Never printed in full."""

    username: str = ""
    security_level: str = "authPriv"
    auth_protocol: str = "sha256"
    auth_passphrase: str = ""
    priv_protocol: str = "aes128"
    priv_passphrase: str = ""
    community: str = ""
    source: str = ""

    @property
    def is_v3(self) -> bool:
        return self.security_level != "v2c"

    @property
    def needs_auth(self) -> bool:
        return self.security_level in ("authNoPriv", "authPriv")

    @property
    def needs_priv(self) -> bool:
        return self.security_level == "authPriv"

    def redacted(self) -> str:
        """What a report or a log line is allowed to say."""
        if not self.is_v3:
            return "v2c, community *** (%s)" % (self.source or "unknown")
        return "SNMPv3 %s, user %s, auth %s/***, priv %s/*** (%s)" % (
            self.security_level,
            self.username or "?",
            self.auth_protocol if self.needs_auth else "none",
            self.priv_protocol if self.needs_priv else "none",
            self.source or "unknown",
        )


def credentials_path(explicit=None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    from_env = os.environ.get(ENV_PATH)
    if from_env:
        return Path(from_env).expanduser()
    return Path(DEFAULT_FILENAME)


def _normalise(entry, source):
    security = str(entry.get("security_level") or "").strip() or (
        "v2c" if entry.get("community") else "authPriv"
    )
    if security not in SECURITY_LEVELS:
        raise CredentialError(
            "security_level %r is not one of %s" % (security, ", ".join(SECURITY_LEVELS))
        )
    auth = str(entry.get("auth_protocol") or "sha256").strip().lower()
    if auth not in AUTH_PROTOCOLS:
        raise CredentialError(
            "auth_protocol %r is not one of %s" % (auth, ", ".join(AUTH_PROTOCOLS))
        )
    priv = str(entry.get("priv_protocol") or "aes128").strip().lower()
    if priv not in PRIV_PROTOCOLS:
        raise CredentialError(
            "priv_protocol %r is not one of %s" % (priv, ", ".join(PRIV_PROTOCOLS))
        )
    return Credentials(
        username=str(entry.get("username") or "").strip(),
        security_level=security,
        auth_protocol=auth,
        auth_passphrase=str(entry.get("auth_passphrase") or ""),
        priv_protocol=priv,
        priv_passphrase=str(entry.get("priv_passphrase") or ""),
        community=str(entry.get("community") or ""),
        source=source,
    )


def git_tracked(path: Path) -> bool:
    """True when git knows this file. That means it is, or was, committed."""
    directory = path.parent if str(path.parent) else Path(".")
    try:
        result = subprocess.run(
            ["git", "-C", str(directory), "ls-files", "--error-unmatch", path.name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def is_example_file(path: Path) -> bool:
    """credentials.example.json is meant to be committed: it holds placeholders."""
    return ".example." in path.name or path.name.endswith(".example")


def assert_not_committed(path: Path):
    """Refuse to use a credentials file that git is tracking."""
    if is_example_file(path):
        # The example is in the repository on purpose and carries no real
        # passphrase. assert_usable still refuses its placeholders.
        return
    if not path.exists():
        return
    if git_tracked(path):
        raise CredentialError(
            "refusing to run: %s is tracked by git, so the passphrases in it are "
            "committed. Run `git rm --cached %s`, add it to .gitignore, and rotate "
            "the credentials on the switches." % (path, path)
        )


def looks_like_placeholder(value: str) -> bool:
    text = (value or "").strip().lower()
    return text in PLACEHOLDERS or text.startswith("<") or text.startswith("change-me")


def assert_usable(credentials: Credentials, switch_name: str):
    """A credential set that cannot work, or that was never filled in, stops the run."""
    if credentials.is_v3:
        if not credentials.username:
            raise CredentialError(
                "switch %s: SNMPv3 needs a username, and none was given" % switch_name
            )
        if credentials.needs_auth and looks_like_placeholder(credentials.auth_passphrase):
            raise CredentialError(
                "switch %s: the SNMPv3 auth passphrase is missing or still a placeholder"
                % switch_name
            )
        if credentials.needs_priv and looks_like_placeholder(credentials.priv_passphrase):
            raise CredentialError(
                "switch %s: the SNMPv3 privacy passphrase is missing or still a placeholder"
                % switch_name
            )
        if credentials.needs_auth and len(credentials.auth_passphrase) < 8:
            raise CredentialError(
                "switch %s: SNMPv3 auth passphrases must be at least 8 characters"
                % switch_name
            )
        if credentials.needs_priv and len(credentials.priv_passphrase) < 8:
            raise CredentialError(
                "switch %s: SNMPv3 privacy passphrases must be at least 8 characters"
                % switch_name
            )
    else:
        if looks_like_placeholder(credentials.community):
            raise CredentialError(
                "switch %s: the v2c community is missing or still a placeholder" % switch_name
            )


def _from_environment(name: str):
    prefix = ENV_PREFIX + re.sub(r"[^A-Za-z0-9]", "_", name).upper() + "_"
    values = {}
    mapping = {
        "USERNAME": "username",
        "SECURITY_LEVEL": "security_level",
        "AUTH_PROTOCOL": "auth_protocol",
        "AUTH_PASSPHRASE": "auth_passphrase",
        "PRIV_PROTOCOL": "priv_protocol",
        "PRIV_PASSPHRASE": "priv_passphrase",
        "COMMUNITY": "community",
    }
    for suffix, field_name in mapping.items():
        value = os.environ.get(prefix + suffix)
        if value:
            values[field_name] = value
    if not values:
        return None
    values.setdefault("security_level", "authPriv")
    return _normalise(values, "environment variables %s*" % prefix)


def load_credentials(path=None, require_file=False):
    """Return {switch name: Credentials}, plus "*" for defaults.

    A switch with no entry of its own falls back to "*", then to the
    environment variables for that switch name.
    """
    path = credentials_path(path)
    assert_not_committed(path)
    table = {}
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CredentialError("cannot read %s: %s" % (path, exc))
        if not isinstance(raw, dict):
            raise CredentialError("%s must hold a JSON object" % path)
        entries = raw.get("switches", raw)
        for name, entry in entries.items():
            if not isinstance(entry, dict):
                raise CredentialError("%s: the entry for %r must be an object" % (path, name))
            table[name] = _normalise(entry, "file %s" % path)
    elif require_file:
        raise CredentialError(
            "no credentials file at %s. Copy credentials.example.json to %s, fill it in, "
            "and keep it out of git (it is already in .gitignore)." % (path, path)
        )
    return table


def credentials_for(name, table, path=None):
    """Find the credentials for one switch: file entry, then '*', then env vars."""
    if name in table:
        return table[name]
    if "*" in table:
        found = table["*"]
        return Credentials(**{**found.__dict__, "source": found.source + " (default entry)"})
    from_env = _from_environment(name)
    if from_env is not None:
        return from_env
    return None


def inventory_has_secrets(path):
    """Refuse an inventory that carries a community or a passphrase column."""
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            header = handle.readline()
    except OSError:
        return []
    columns = [column.strip().lower() for column in header.split(",")]
    return [column for column in columns if column in SECRET_COLUMNS]


def example_inventory_row():
    return {
        "name": "CORE-SW1",
        "host": "10.20.0.11",
        "platform": "cisco",
        "credential": "CORE-SW1",
    }
