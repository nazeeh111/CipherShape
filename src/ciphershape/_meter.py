"""Measure one worker with its own wait4 result on Linux or macOS."""
import os
import sys


if __name__ == "__main__":
    # Inherit the session, resource limits and streams from runtime.native.
    # Using wait4 here avoids host metadata queries from /usr/bin/time -l.
    command = sys.argv[1:]
    pid = os.posix_spawn(command[0], command, os.environ)
    _, status, usage = os.wait4(pid, 0)
    if os.waitstatus_to_exitcode(status) != 0:
        raise SystemExit(1)
    unit = 1 if sys.platform == "darwin" else 1024  # bytes on Darwin, KiB on Linux
    print(f"\nCS_RSS_BYTES={usage.ru_maxrss * unit}", file=sys.stderr)
