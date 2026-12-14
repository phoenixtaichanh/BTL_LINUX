"""Tests for the path confinement of the SFTP client.

The virtual root is the client side half of the defence in depth model, so
the tests below check the property that matters: a path handed to the server
always stays inside the root, and an attempt to leave it is refused.

The root lives on the *server*, so the fake SFTP client below records the
paths it is asked about instead of touching a real filesystem.
"""

from __future__ import annotations

import os
import sys

import pytest


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from btl.sftp.client import SFTPClient  # noqa: E402
from btl.utils.errors import ValidationError  # noqa: E402


class RecordingSftp:
    """A fake SFTP client that records the paths it is asked about."""

    def __init__(self, existing=None) -> None:
        self.requested: "list[str]" = []
        self.existing = set(existing or [])

    def stat(self, path):
        self.requested.append(path)
        if path not in self.existing:
            raise IOError(f"no such file: {path}")
        return _FakeStat(path)

    def listdir_attr(self, path):
        self.requested.append(path)
        if path not in self.existing:
            raise IOError(f"no such directory: {path}")
        return []

    def open(self, path, mode="rb"):
        self.requested.append(path)
        raise IOError("not used by these tests")


class _FakeStat:
    def __init__(self, path: str) -> None:
        self.filename = os.path.basename(path)
        self.st_size = 0
        self.st_mode = 0o100644
        self.st_mtime = 0.0


JAIL = "/opt/sftp-jails/ftpsvc"


class TestVirtualRoot:
    def test_the_root_itself_resolves_to_the_jail(self):
        client = SFTPClient(RecordingSftp(), root=JAIL)

        assert client.resolve("/") == JAIL

    def test_a_relative_path_is_joined_onto_the_root(self):
        client = SFTPClient(RecordingSftp(), root=JAIL)

        assert client.resolve("/upload") == f"{JAIL}/upload"

    def test_a_path_already_inside_the_root_is_left_alone(self):
        client = SFTPClient(RecordingSftp(), root=JAIL)

        assert client.resolve(f"{JAIL}/upload/data.csv") == f"{JAIL}/upload/data.csv"

    def test_a_parent_directory_reference_is_refused(self):
        client = SFTPClient(RecordingSftp(), root=JAIL)

        with pytest.raises(ValidationError):
            client.resolve("../../../etc/passwd")

    def test_an_absolute_path_outside_the_root_is_confined_to_it(self):
        # An absolute path is not an escape: it is resolved inside the root,
        # which is the whole point of a virtual root.
        client = SFTPClient(RecordingSftp(), root=JAIL)

        assert client.resolve("/etc/passwd") == f"{JAIL}/etc/passwd"

    def test_a_sibling_directory_with_a_shared_prefix_is_confined_to_it(self):
        # "/opt/sftp-jails/ftpsvc-other" starts with the root as a string
        # but is a different directory, so it must not be used as it is.
        client = SFTPClient(RecordingSftp(), root=JAIL)

        resolved = client.resolve("/opt/sftp-jails/ftpsvc-other/passwd")

        assert resolved == f"{JAIL}/opt/sftp-jails/ftpsvc-other/passwd"

    def test_the_server_receives_the_confined_path(self):
        fake = RecordingSftp(existing={JAIL, f"{JAIL}/upload"})
        client = SFTPClient(fake, root=JAIL)

        client.listdir("/upload")

        assert fake.requested
        for path in fake.requested:
            assert path.startswith(JAIL)
        assert fake.requested[-1] == f"{JAIL}/upload"

    def test_a_missing_path_is_reported_when_existence_is_required(self):
        fake = RecordingSftp(existing={JAIL})
        client = SFTPClient(fake, root=JAIL)

        with pytest.raises(ValidationError):
            client.resolve("/upload", must_exist=True)

    def test_without_a_root_an_absolute_path_is_used_as_given(self):
        client = SFTPClient(RecordingSftp())

        assert client.resolve("/home/alice/file.txt") == "/home/alice/file.txt"

    def test_without_a_root_a_relative_path_is_refused(self):
        client = SFTPClient(RecordingSftp())

        with pytest.raises(ValidationError):
            client.resolve("home/alice/file.txt")
