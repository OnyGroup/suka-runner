"""Run an actual synthetic build against the compiled Go server. No external network."""
import json
import os
import pathlib
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

binary = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "bin/suka-runner-linux-amd64").resolve()
with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    repo = root / "repo"
    repo.mkdir()
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo, stderr=subprocess.STDOUT, text=True).strip()
    git("init", "-b", "main")
    (repo / "hello.txt").write_text("hello from a real checkout\n")
    git("add", ".")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "fixture")
    sha = git("rev-parse", "HEAD")
    policy = {"schema": 1, "repositories": {"demo/fixture": {"url": str(repo), "refs": ["refs/heads/main"]}},
              "profiles": {"test": {"image": "registry.example.invalid/worker@sha256:" + "a"*64,
                                    "command": ["sh", "-c", "grep -q 'hello from a real checkout' hello.txt && echo CI_TEST_PASSED"],
                                    "timeout_seconds": 15}}}
    path = root / "policy.json"
    path.write_text(json.dumps(policy))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    token = secrets.token_hex(32)
    env = dict(os.environ, SUKA_RUNNER_TOKEN=token)
    proc = subprocess.Popen([str(binary), "--policy", str(path), "--data", str(root / "state"), "--listen",
                             f"127.0.0.1:{port}", "--backend", "trusted-local", "--allow-trusted-local"], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    def call(path, data=None, key=None):
        headers = {"Authorization": "Bearer " + token}
        if key:
            headers["Idempotency-Key"] = key
        if data is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        return urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers=headers), timeout=2).read()
    try:
        for _ in range(50):
            if proc.poll() is not None:
                raise RuntimeError("server exited")
            try:
                call("/healthz")
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("server not ready")
        req = {"schema": 1, "repository": "demo/fixture", "ref": "refs/heads/main",
               "commit": sha, "event": "manual", "profile": "test"}
        j = json.loads(call("/v1/jobs", req, "demo-1"))
        for _ in range(100):
            j = json.loads(call("/v1/jobs/" + j["id"]))
            if j["status"] not in ("queued", "running"):
                break
            time.sleep(.1)
        assert j["status"] == "succeeded", j
        log = call("/v1/jobs/" + j["id"] + "/log").decode()
        assert "CI_TEST_PASSED" in log
        print("HTTP submission → Git checkout → command execution → successful terminal record: PASS")
        print(json.dumps({k:j[k] for k in ["status", "backend", "request_digest", "policy_digest", "log_digest", "log_truncated"]}, indent=2))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
