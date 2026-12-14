"""Normalise the line endings of the shell scripts.

A shell script that ends its lines with CRLF fails on Linux: the carriage
return becomes part of the command, so ``set -o pipefail`` is read as
``set -o pipefail\r`` and the shell refuses it.  The script also breaks the
shebang line, because the kernel looks for ``/bin/sh`` followed by the
arguments, and the trailing ``\r`` turns the interpreter into ``sh\r``.

This script rewrites every ``.sh`` file with LF endings.  It is idempotent.
"""

from __future__ import annotations

import pathlib
import sys

SCRIPTS = pathlib.Path("scripts")


def main() -> int:
    """Normalise every shell script.

    Returns:
        The exit code of the program.
    """
    changed = []
    for path in sorted(SCRIPTS.glob("*.sh")):
        raw = path.read_bytes()
        if b"\r\n" not in raw:
            continue
        path.write_bytes(raw.replace(b"\r\n", b"\n"))
        changed.append(str(path))

    if changed:
        print("the line endings were fixed in:")
        for name in changed:
            print(f"  {name}")
    else:
        print("every shell script already uses LF endings")

    return 0


if __name__ == "__main__":
    sys.exit(main())
