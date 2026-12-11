"""Run from the repository root on Windows with rex.exe and built examples."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def check(directory):
    runtime = directory / "runtime"
    runtime.mkdir()
    config = directory / "init.lua"
    config.touch()
    env = {k: v for k, v in os.environ.items() if not k.startswith("REX_")}
    env.update(REX_RUNTIME_DIR=str(runtime), REX_AUTOSTART="0")
    children = []

    def start(name, *args):
        path = directory / (name + ".out")
        with path.open("wb") as out, (directory / (name + ".err")).open("wb") as err:
            children.append(subprocess.Popen(args, env=env, stdout=out, stderr=err))
        return path

    def wait(description, probe):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            for child in children:
                if child.poll() is not None:
                    raise RuntimeError(f"{child.args} exited with status {child.returncode}")
            if result := probe():
                return result
            time.sleep(0.1)
        raise TimeoutError(description)

    def cli(*args, check_status=True):
        return subprocess.run(
            ["rex", "--autostart=false", *args], env=env, capture_output=True,
            text=True, encoding="utf-8", check=check_status, timeout=15,
        )

    def call(method, **params):
        return json.loads(cli("api", "call", method, json.dumps(params)).stdout)

    def status():
        reply = cli("server", "status", "--json", check_status=False)
        return json.loads(reply.stdout) if reply.returncode == 0 else None

    def lines(path):
        # The last line might still be in the process of being written.
        return path.read_bytes().split(b"\n")[:-1]

    examples = Path("target/debug/examples")
    try:
        start("server", "rex", "server", "run", "--state-dir", str(directory / "state"),
              "--config", str(config), "--restore=false", "--log-level", "warn")
        info = wait("Rex failed to start", status)
        listener = next(item for item in info["listeners"] if item.get("primary"))
        print("Rex endpoint and primary listener:", info["endpoint"], listener, flush=True)
        native = next(address for address in listener["addresses"]
                      if address.lower().startswith("\\\\.\\pipe\\"))

        discovery = start("discovery", "cargo", "run", "--locked", "--example", "dump")
        explicit = start("explicit", examples / "dump.exe", native)

        def subscribers_ready():
            # A temporary CLI connection emits client events after each tap subscribes.
            call("server.version")
            return lines(discovery) and lines(explicit)

        wait("Waiting for both dump subscribers", subscribers_ready)
        session = call("session.create", label="rextap-windows")["session_id"]

        def saw_session(path):
            for line in lines(path):
                message = json.loads(line)
                event = message["payload"]
                if (message["type"] == "event" and message["seq"] > 0
                        and event["type"] == "session_created"
                        and event["payload"]["session"]["session_id"] == session):
                    return True
            return False

        wait("Waiting for session_created on both taps",
             lambda: saw_session(discovery) and saw_session(explicit))
        print("Both dump clients received session_created for", session, flush=True)

        echo = start("echo", examples / "echo.exe", native, session)
        client_id = wait("Waiting for echo to advertise its action", lambda: lines(echo))[0]
        args = {"test": "named pipe", "n": 42}
        result = call("client.perform", client_id=client_id.decode().strip(),
                      action="example.echo", args=args)
        if result.get("result") != args:
            raise AssertionError(f"Unexpected echo reply: {result}")
        print("Received example.echo reply:", result["result"])
    except Exception:
        for path in directory.glob("*.err"):
            print(f"{path.name}: {path.read_text(encoding='utf-8', errors='replace')}")
        raise
    finally:
        # Disconnect both dump clients (including Cargo's child) before closing the logs.
        for child in children:
            if child.poll() is None:
                if child is children[0]:
                    child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="rextap-live-") as root:
        check(Path(root))
