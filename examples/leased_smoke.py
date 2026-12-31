"""Two real worker processes, one loopback controller; synthetic source only."""
import hashlib
import json
import os
import pathlib
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

binary = pathlib.Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    repo = root / "repo"
    repo.mkdir()
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo, stderr=subprocess.STDOUT, text=True).strip()
    git("init", "-b", "main")
    (repo / "marker.txt").write_text("fixture\n")
    git("add", ".")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "fixture")
    policy = {"schema": 1, "repositories": {"demo/fixture": {"url": str(repo), "refs": ["refs/heads/main"]}},
              "profiles": {"test": {"image": "registry.example.invalid/worker@sha256:" + "a"*64,
                                    "command": ["sh", "-c", "grep -qx fixture marker.txt && echo FIXTURE_PASSED"],
                                    "timeout_seconds": 30}}}
    policy_path = root / "policy.json"
    policy_path.write_text(json.dumps(policy))
    grants = {}
    for name in ("worker-a", "worker-b"):
        token = secrets.token_hex(32)
        token_path = root / (name + ".token")
        token_path.write_text(token)
        token_path.chmod(0o600)
        grants[name] = {"token_digest": "sha256:" + hashlib.sha256(token.encode()).hexdigest(),
                        "repositories": ["demo/fixture"], "profiles": ["test"]}
    config = root / "workers.json"
    config.write_text(json.dumps({"schema": 1, "lease_seconds": 10, "workers": grants}))
    config.chmod(0o600)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    address = f"127.0.0.1:{port}"
    base = "http://" + address
    admin = secrets.token_hex(32)
    controller = subprocess.Popen([str(binary), "--backend", "leased-fixture", "--allow-fixture-workers",
                                   "--worker-config", str(config), "--policy", str(policy_path),
                                   "--data", str(root / "controller"), "--listen", address],
                                  env=dict(os.environ, SUKA_RUNNER_TOKEN=admin))
    workers = []
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def call(path, data=None, key=None):
        headers = {"Authorization": "Bearer " + admin}
        if key:
            headers["Idempotency-Key"] = key
        if data is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        with opener.open(urllib.request.Request(base + path, data=data, headers=headers), timeout=2) as r:
            return json.load(r)
    try:
        for _ in range(50):
            assert controller.poll() is None, "controller exited"
            try:
                call("/healthz")
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("controller not ready")
        req = {"schema": 1, "repository": "demo/fixture", "ref": "refs/heads/main",
               "commit": git("rev-parse", "HEAD"), "event": "manual", "profile": "test"}
        jobs = [call("/v1/jobs", req, f"fixture-{i}") for i in range(2)]
        for name in grants:
            workers.append(subprocess.Popen([str(binary), "worker", "start", "--fixture-only", "--once",
                                             "--server", base, "--worker-id", name,
                                             "--token-file", str(root / (name + ".token")),
                                             "--policy", str(policy_path), "--data", str(root / name)]))
        for worker in workers:
            assert worker.wait(timeout=45) == 0, "worker failed"
        results = [call("/v1/jobs/" + j["id"]) for j in jobs]
        assert {j["lease"]["worker"] for j in results} == set(grants)
        assert len({j["lease"]["id"] for j in results}) == 2
        for j in results:
            assert j["status"] == "succeeded" and j["worker_reported"] is True
            log = (root / j["lease"]["worker"] / (j["id"] + ".log")).read_bytes()
            assert b"FIXTURE_PASSED" in log
            assert j["log_digest"] == "sha256:" + hashlib.sha256(log).hexdigest()
        print("PASS: two separate processes claimed and executed distinct jobs; worker-local log digests matched")
    finally:
        for proc in workers + [controller]:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
