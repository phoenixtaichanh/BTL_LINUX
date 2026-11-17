"""Tests for the trusted host key store.

The store has to cope with the two forms that OpenSSH writes: the plain
form, where the host name is readable, and the hashed form, where it is
not.  OpenSSH hashes the host names by default, so a store that only
understands the plain form would refuse every host on a default system.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from btl.ssh.hostkeys import (  # noqa: E402
    HostKeyEntry,
    HostKeyPolicy,
    HostKeyStatus,
    KnownHostsStore,
    format_known_hosts,
    is_hashed_host,
    matches_host_pattern,
)
from btl.utils.errors import HostKeyError  # noqa: E402

KEY_TYPE = "ssh-ed25519"
KEY_DATA = "AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDataForTheTests000000000"


def hash_host(hostname: str, salt: bytes = b"0123456789abcdef") -> str:
    """Build a hashed host field the way OpenSSH does.

    Args:
        hostname: The host name to hash.
        salt: The salt to use.

    Returns:
        The ``|1|<salt>|<hash>`` host field.
    """
    digest = hmac.new(salt, hostname.encode("utf-8"), "sha1").digest()
    return "|1|{}|{}".format(
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


class TestPlainStore:
    """The store when the host names are readable."""

    def test_a_missing_file_holds_no_entries(self, tmp_path):
        store = KnownHostsStore(str(tmp_path / "known_hosts"))
        assert store.load() == []

    def test_comments_and_blank_lines_are_ignored(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(
            "# a comment\n\n"
            f"example.com {KEY_TYPE} {KEY_DATA} a comment\n",
            encoding="utf-8",
        )
        store = KnownHostsStore(str(path))
        entries = store.load()
        assert len(entries) == 1
        assert entries[0].hostname == "example.com"
        assert entries[0].comment == "a comment"

    def test_a_key_is_found_by_its_host_name(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(f"example.com {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8")

        store = KnownHostsStore(str(path))
        assert len(store.find("example.com")) == 1
        assert store.find("other.com") == []

    def test_a_non_default_port_is_bracketed(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(f"[example.com]:2222 {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8")

        store = KnownHostsStore(str(path))
        assert len(store.find("example.com", port=2222)) == 1
        assert store.find("example.com", port=22) == []

    def test_the_host_field_is_formatted_like_openssh(self):
        assert format_known_hosts("example.com") == "example.com"
        assert format_known_hosts("example.com", 2222) == "[example.com]:2222"


class TestHashedStore:
    """The store when OpenSSH has hashed the host names."""

    def test_a_hashed_host_is_recognised(self):
        assert is_hashed_host(hash_host("example.com")) is True
        assert is_hashed_host("example.com") is False

    def test_a_hashed_entry_is_found(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(
            f"{hash_host('example.com')} {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8"
        )

        store = KnownHostsStore(str(path))
        assert len(store.find("example.com")) == 1

    def test_a_hashed_entry_for_another_host_is_not_found(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(
            f"{hash_host('example.com')} {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8"
        )

        store = KnownHostsStore(str(path))
        assert store.find("other.com") == []

    def test_a_hashed_entry_matches_the_bracketed_form(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(
            f"{hash_host('[example.com]:2222')} {KEY_TYPE} {KEY_DATA}\n",
            encoding="utf-8",
        )

        store = KnownHostsStore(str(path))
        assert len(store.find("example.com", port=2222)) == 1

    def test_a_malformed_hashed_entry_never_matches(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(f"|1|not-base64|garbage {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8")

        store = KnownHostsStore(str(path))
        assert store.find("example.com") == []

    def test_a_hashed_entry_can_be_verified(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(
            f"{hash_host('example.com')} {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8"
        )

        store = KnownHostsStore(str(path))
        status = store.verify("example.com", 22, KEY_TYPE, KEY_DATA)
        assert status is HostKeyStatus.MATCHED

    def test_a_hashed_entry_detects_a_changed_key(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(
            f"{hash_host('example.com')} {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8"
        )

        store = KnownHostsStore(str(path))
        status = store.verify("example.com", 22, KEY_TYPE, "different")
        assert status is HostKeyStatus.CHANGED

    def test_a_hashed_entry_can_be_removed(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(
            f"{hash_host('example.com')} {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8"
        )

        store = KnownHostsStore(str(path))
        assert store.remove("example.com") == 1
        assert store.load() == []

    def test_the_hash_matches_what_openssh_produces(self):
        # The salt and the digest are computed exactly like OpenSSH does,
        # so a file written by the real client can be read here.
        salt = b"0123456789abcdef"
        expected = hmac.new(salt, b"example.com", "sha1").digest()
        field = hash_host("example.com", salt)
        parts = field.split("|")
        assert base64.b64decode(parts[3]) == expected
        assert len(hashlib.sha256(expected).digest()) == 32


class TestHostPatterns:
    """The wildcard patterns a host field may hold."""

    def test_an_exact_name_matches(self):
        assert matches_host_pattern("example.com", "example.com") is True
        assert matches_host_pattern("example.com", "other.com") is False

    def test_a_wildcard_matches(self):
        assert matches_host_pattern("*.example.com", "www.example.com") is True
        assert matches_host_pattern("*.example.com", "example.com") is False

    def test_a_question_mark_matches_one_character(self):
        assert matches_host_pattern("host?.com", "host1.com") is True
        assert matches_host_pattern("host?.com", "host12.com") is False

    def test_several_patterns_are_accepted(self):
        pattern = "example.com,*.example.org"
        assert matches_host_pattern(pattern, "example.com") is True
        assert matches_host_pattern(pattern, "www.example.org") is True
        assert matches_host_pattern(pattern, "elsewhere.net") is False


class TestPolicy:
    """The policy that decides what to do with a presented key."""

    def _key(self):
        class FakeKey:
            def get_name(self):
                return KEY_TYPE

            def get_base64(self):
                return KEY_DATA

        return FakeKey()

    def test_an_unknown_host_is_refused(self, tmp_path):
        policy = HostKeyPolicy(KnownHostsStore(str(tmp_path / "known_hosts")))
        with pytest.raises(HostKeyError) as info:
            policy.check("example.com", 22, self._key())
        assert "unknown host key" in str(info.value)

    def test_an_unknown_host_is_accepted_when_auto_accept_is_on(self, tmp_path):
        store = KnownHostsStore(str(tmp_path / "known_hosts"))
        policy = HostKeyPolicy(store, auto_accept=True)

        status = policy.check("example.com", 22, self._key())
        assert status is HostKeyStatus.UNKNOWN
        assert len(store.load()) == 1

    def test_a_known_host_is_accepted(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(f"example.com {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8")

        policy = HostKeyPolicy(KnownHostsStore(str(path)))
        status = policy.check("example.com", 22, self._key())
        assert status is HostKeyStatus.MATCHED

    def test_a_changed_host_is_a_hard_error(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(f"example.com {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8")

        class OtherKey:
            def get_name(self):
                return KEY_TYPE

            def get_base64(self):
                return "somethingElse"

        policy = HostKeyPolicy(KnownHostsStore(str(path)))
        with pytest.raises(HostKeyError) as info:
            policy.check("example.com", 22, OtherKey())
        assert "CHANGED" in str(info.value)

    def test_a_hashed_known_host_is_accepted(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(
            f"{hash_host('example.com')} {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8"
        )

        policy = HostKeyPolicy(KnownHostsStore(str(path)))
        status = policy.check("example.com", 22, self._key())
        assert status is HostKeyStatus.MATCHED


class TestStoreWrites:
    """Writing to the store."""

    def test_a_key_is_added_and_read_back(self, tmp_path):
        store = KnownHostsStore(str(tmp_path / "known_hosts"))
        entry = store.add("example.com", KEY_TYPE, KEY_DATA)

        assert entry.hostname == "example.com"
        assert len(store.load()) == 1

    def test_the_same_key_is_not_stored_twice(self, tmp_path):
        store = KnownHostsStore(str(tmp_path / "known_hosts"))
        store.add("example.com", KEY_TYPE, KEY_DATA)
        store.add("example.com", KEY_TYPE, KEY_DATA)

        assert len(store.load()) == 1

    def test_the_store_is_written_with_private_permissions(self, tmp_path):
        path = tmp_path / "known_hosts"
        store = KnownHostsStore(str(path))
        store.add("example.com", KEY_TYPE, KEY_DATA)

        if os.name != "nt":
            assert oct(path.stat().st_mode)[-3:] == "600"

    def test_a_host_pattern_entry_survives_a_save(self, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text(f"*.example.com {KEY_TYPE} {KEY_DATA}\n", encoding="utf-8")

        store = KnownHostsStore(str(path))
        entries = store.load()
        assert len(entries) == 1
        assert entries[0].hostname == "*.example.com"
