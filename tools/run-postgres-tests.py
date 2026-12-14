#!/usr/bin/env python3
# Copyright (C) 2026 Greenbone AG
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run a command against an isolated, temporary PostgreSQL server.

Example:
    tools/run-postgres-tests.py --keep-on-failure -- \
        build/src/manage-sql-scan-cluster-integration-test

Requires PostgreSQL server tools and an unprivileged user. The command receives
standard libpq variables, GVMD_TEST_POSTGRES_SOCKET and GVMD_TEST_POSTGRES_PORT.
Test output is collected in test.log and printed after the command finishes.
"""

import argparse
import getpass
import math
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile


class Interrupted(Exception):
    """Request cleanup before returning the conventional signal exit status."""

    def __init__(self, signum):
        self.signum = signum


def interrupt(signum, _frame):
    raise Interrupted(signum)


def postgres_tools(directory):
    """Find matching server tools without assuming a PostgreSQL version."""
    if directory is None:
        pg_config = shutil.which("pg_config")
        if pg_config:
            directory = subprocess.check_output(
                [pg_config, "--bindir"], text=True
            ).strip()
    tools = {}
    for name in ("initdb", "pg_ctl"):
        path = str(Path(directory) / name) if directory else shutil.which(name)
        if not path or not os.access(path, os.X_OK):
            raise RuntimeError(f"Cannot find {name}; use --pg-bindir.")
        tools[name] = path
    return tools


def run_tests(command, environment, logfile, timeout):
    """Preserve command status and stop its process group on interruption."""
    with logfile.open("w") as output:
        process = subprocess.Popen(
            command, env=environment, stdout=output, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            print(f"Test command timed out after {timeout} seconds.", file=sys.stderr)
            return 124
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--pg-bindir", help="Directory containing initdb and pg_ctl")
    parser.add_argument(
        "--keep-on-failure", action="store_true",
        help="Retain the temporary database and logs if any step fails",
    )
    parser.add_argument(
        "--timeout", type=float, default=300,
        help="Test command timeout in seconds (default: 300)",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        parser.error("a test executable or CTest command is required after --")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive")

    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupt)

    root = None
    status = 1
    stopped = True
    try:
        tools = postgres_tools(args.pg_bindir)
        root = Path(tempfile.mkdtemp(prefix="gvmd-pg-"))
        data, socket = root / "data", root / "socket"
        socket.mkdir()
        print(f"Temporary PostgreSQL directory: {root}", flush=True)
        username = getpass.getuser()
        with (root / "init.log").open("w") as output:
            subprocess.run(
                [tools["initdb"], "-D", str(data), "-A", "trust", "--no-locale",
                 "-E", "UTF8", "--username", username],
                stdout=output, stderr=subprocess.STDOUT, check=True, timeout=60,
            )
        with (root / "control.log").open("w") as output:
            subprocess.run(
                [tools["pg_ctl"], "-D", str(data), "-l", str(root / "server.log"),
                 "-o", f"-h '' -k {shlex.quote(str(socket))} -p 5432 -F",
                 "-t", "30", "-w", "start"],
                stdout=output, stderr=subprocess.STDOUT, check=True, timeout=40,
            )

        environment = os.environ.copy()
        for key in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGOPTIONS"):
            environment.pop(key, None)
        environment.update(
            PGHOST=str(socket), PGPORT="5432", PGDATABASE="postgres", PGUSER=username,
            GVMD_TEST_POSTGRES_SOCKET=str(socket), GVMD_TEST_POSTGRES_PORT="5432",
        )
        status = run_tests(command, environment, root / "test.log", args.timeout)
        if status < 0:
            status = 128 - status
    except Interrupted as error:
        status = 128 + error.signum
        print(f"Interrupted by signal {error.signum}.", file=sys.stderr)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"PostgreSQL test runner: {error}", file=sys.stderr)
    finally:
        # Do not let a second interrupt prevent server shutdown.
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, signal.SIG_IGN)
        if root is not None:
            if (root / "data" / "postmaster.pid").exists():
                try:
                    with (root / "control.log").open("a") as output:
                        subprocess.run(
                            [tools["pg_ctl"], "-D", str(root / "data"), "-m", "fast",
                             "-t", "30", "-w", "stop"],
                            stdout=output, stderr=subprocess.STDOUT, check=True,
                            timeout=40,
                        )
                except (OSError, subprocess.SubprocessError) as error:
                    stopped = False
                    status = status or 1
                    print(f"Could not stop PostgreSQL: {error}", file=sys.stderr)
            test_log = root / "test.log"
            if test_log.exists():
                with test_log.open() as output:
                    shutil.copyfileobj(output, sys.stdout)
            if status:
                for name in ("init.log", "control.log", "server.log"):
                    logfile = root / name
                    if logfile.exists():
                        print(f"Last lines of {logfile}:", file=sys.stderr)
                        print("\n".join(logfile.read_text().splitlines()[-15:]),
                              file=sys.stderr)
            if not stopped or (status and args.keep_on_failure):
                print(f"Retained PostgreSQL artifacts: {root}", file=sys.stderr)
            else:
                shutil.rmtree(root)
    return status


if __name__ == "__main__":
    sys.exit(main())
