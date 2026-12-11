"""Run against the official macOS app using a fresh home and a foreground server."""

import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time


def environment(directory):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("REX_", "XDG_"))}
    env.update(HOME=str(directory), REX_AUTOSTART="0")
    return env


def run(cli, env, *args, check=True):
    return subprocess.run(
        [cli, "--autostart=false", *args], env=env, text=True, capture_output=True,
        check=check, timeout=15,
    )


def socket_paths(cli, directory, env):
    default = directory / "Library/Application Support/rex/server.sock"
    for variable, location, mode, suffix in [
        (None, None, None, default),
        ("XDG_RUNTIME_DIR", "runtime", 0o700, "rex/server.sock"),
        ("XDG_STATE_HOME", "state", 0o700, default),
        ("REX_RUNTIME_DIR", "rex-run", 0o700, "server.sock"),
        ("XDG_RUNTIME_DIR", "missing", None, None),
        ("XDG_RUNTIME_DIR", "world-readable", 0o755, None),
    ]:
        case = env.copy()
        expected = default
        if variable is not None:
            override = directory / location
            if mode is not None:
                override.mkdir()
                override.chmod(mode)
            case[variable] = str(override)
            expected = override / suffix if suffix is not None else None
        offline = run(cli, case, "server", "status", "--json", check=False)
        if offline.returncode == 0:
            raise RuntimeError(f"status unexpectedly found a running server: {offline.stdout}")
        print(f"{variable or 'default'} ({location or 'home'}): {offline.stderr.strip()}", flush=True)
        if expected is not None and f"dial unix {expected}:" not in offline.stderr:
            raise AssertionError(f"Expected Rex to use the socket at {expected}")


def dump_one_event(env, cli, description):
    dump_env = env | {"PATH": str(Path(env["HOME"]) / "empty-path")}
    process = subprocess.Popen(
        [Path("target/debug/examples/dump").resolve()],
        env=dump_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        # A fresh session emits a lifecycle event even on Rex versions that
        # don't publish individual CLI client connections.
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"{description}: {process.stderr.read().decode()}")
            run(cli, env, "api", "call", "session.create",
                json.dumps({"label": "rextap-discovery"}))
            if select.select([process.stdout], [], [], 1)[0]:
                line = process.stdout.readline()
                if line and json.loads(line).get("type") == "event":
                    print(f"{description}: {line.decode().strip()}", flush=True)
                    return
        raise TimeoutError(f"{description}: no control event")
    finally:
        if process.poll() is None:
            process.terminate()
        process.communicate(timeout=10)


def subscribe(cli, directory, env):
    # Record discovery's invocation at the managed app location, then run the
    # actual signed binary from the disk image with the same environment.
    installed = (directory / "Library/Application Support/com.superlogical.rex/RexServer"
                 / "Versions/Current/Rex Server.app/Contents/MacOS/rex")
    installed.parent.mkdir(parents=True)
    trace = directory / "cli-args"
    installed.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$@" >> "$REXTAP_SMOKE_TRACE"\n'
        'exec "$REXTAP_SMOKE_CLI" "$@"\n'
    )
    installed.chmod(0o700)
    env = env | {"REXTAP_SMOKE_TRACE": str(trace), "REXTAP_SMOKE_CLI": str(cli)}
    (directory / "empty-path").mkdir()
    config = directory / "init.lua"
    config.touch()
    socket = directory / "Library/Application Support/rex/server.sock"
    offline = run(cli, env, "server", "status", "--json", check=False)
    if offline.returncode == 0 or f"dial unix {socket}:" not in offline.stderr:
        raise RuntimeError("The test requires its own unused socket under the temporary home")
    server = subprocess.Popen(
        [cli, "server", "run", "--restore=false", "--config", config,
         "--state-dir", directory / "state"],
        env=env,
    )
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if server.poll() is not None:
                raise RuntimeError(f"Rex server exited with {server.returncode}")
            status = run(cli, env, "server", "status", "--json", check=False)
            if status.returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise TimeoutError("Rex failed to start")
        info = json.loads(status.stdout)
        print("Live primary listener:", info.get("endpoint"), info.get("listeners"), flush=True)
        primary = next(item for item in info["listeners"] if item.get("primary"))
        if str(socket) not in primary["addresses"] or not socket.is_socket():
            raise AssertionError(f"Expected the primary socket at {socket}")
        dump_one_event(env, cli, "bundled CLI off PATH")
        args = trace.read_text().splitlines()
        if args != ["--autostart=false", "server", "status", "--json"]:
            raise AssertionError(f"Unexpected arguments passed to bundled CLI: {args!r}")
        print("Recorded the managed CLI invocation:", args, flush=True)
        installed.unlink()
        dump_one_event(env, cli, "socket only")
    finally:
        server.terminate()
        server.wait(timeout=10)


if __name__ == "__main__":
    bundle = Path(sys.argv[2]) / "Contents/Helpers/Rex Server.rex"
    cli = bundle / "Contents/MacOS/rex"
    print("Bundled CLI:", cli, flush=True)
    # A short path leaves room for Darwin's Unix socket name limit.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="rt-mac-") as home:
        directory = Path(home)
        env = environment(directory)
        print(run(cli, env, "version").stdout, flush=True)
        if sys.argv[1] == "paths":
            socket_paths(cli, directory, env)
        else:
            subscribe(cli, directory, env)
