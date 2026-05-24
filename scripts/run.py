#!/usr/bin/env python3
"""Run the CrowdStrike Starlark integration locally.

Loads credentials from .env at the repo root, picks the right starlark-runner
binary for the current platform, and invokes it with -script and -params.

Usage:
    python3 scripts/run.py                  # output to stdout
    python3 scripts/run.py results.json     # output to file

The .env file must define:
    CROWDSTRIKE_API_URL
    CROWDSTRIKE_CLIENT_ID
    CROWDSTRIKE_CLIENT_SECRET
"""

from __future__ import annotations

import argparse
import os
import platform
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = REPO_ROOT / ".env"
SCRIPT = REPO_ROOT / "integrations" / "crowdstrike" / "crowdstrike.star"
RUNNER_DIR = REPO_ROOT / "vendor"
REQUIRED_VARS = (
    "CROWDSTRIKE_API_URL",
    "CROWDSTRIKE_CLIENT_ID",
    "CROWDSTRIKE_CLIENT_SECRET",
)


def load_env(path: Path) -> dict[str, str]:
    """
    Minimal .env parser: KEY=VALUE per line, # for comments, blank lines ignored.
    """
    if not path.is_file():
        sys.exit(
            f"Error: {path.name} not found at {path}. "
            f"Copy .env.example to .env and fill in credentials."
        )

    env: dict[str, str] = {}
    for lineno, raw in enumerate(path.read_text().splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            sys.exit(f"{path.name}:{lineno}: malformed line (no '='): {raw!r}")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        env[key] = value
    return env


def pick_runner() -> Path:
    """Select the prebuilt starlark-runner binary for this platform."""
    system = platform.system()
    if system == "Darwin":
        binary = RUNNER_DIR / "starlark-runner-mac"
    elif system == "Linux":
        binary = RUNNER_DIR / "starlark-runner-linux"
    else:
        sys.exit(f"Unsupported platform: {system}")

    if not binary.is_file():
        sys.exit(f"Runner binary not found at {binary}")
    if not os.access(binary, os.X_OK):
        sys.exit(f"Runner binary is not executable: {binary}")
    return binary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output",
        nargs="?",
        help="Optional path to write JSON results. Omit to print to stdout.",
    )
    args = parser.parse_args()

    env = load_env(ENV_FILE)
    missing = [v for v in REQUIRED_VARS if not env.get(v)]
    if missing:
        sys.exit(f"Missing required vars in .env: {', '.join(missing)}")

    runner = pick_runner()

    # The runner's contract: only api_url / api_key / api_secret are accepted.
    params = (
        f"api_url={env['CROWDSTRIKE_API_URL']},"
        f"api_key={env['CROWDSTRIKE_CLIENT_ID']},"
        f"api_secret={env['CROWDSTRIKE_CLIENT_SECRET']}"
    )

    cmd = [str(runner), "-script", str(SCRIPT), "-params", params]
    if args.output:
        cmd.extend(["-output", args.output])

    os.execvp(cmd[0], cmd)


if __name__ == "__main__":
    sys.exit(main())
