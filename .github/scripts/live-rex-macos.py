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
    for variable in (None, "XDG_RUNTIME_DIR", "XDG_STATE_HOME", "REX_RUNTIME_DIR"):
        case = env.copy()
        if variable is not None:
            override = directory / variable
            override.mkdir(mode=0o700)
            case[variable] = str(override)
        offline = run(cli, case, "server", "status", "--json", check=False)
        if offline.returncode == 0:
            raise RuntimeError(f"status unexpectedly found a running server: {offline.stdout}")
        print(f"{variable or 'default'}: {offline.stderr.strip()}", flush=True)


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


def subscribe(cli, bundle, directory, env):
    # Recreate the server bundle layout that Rex.app installs for its user.
    current = directory / "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current"
    current.mkdir(parents=True)
    installed = current / "Rex Server.app"
    installed.symlink_to(bundle, target_is_directory=True)
    (directory / "empty-path").mkdir()
    config = directory / "init.lua"
    config.touch()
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
        dump_one_event(env, cli, "bundled CLI off PATH")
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
            subscribe(cli, bundle, directory, env)
