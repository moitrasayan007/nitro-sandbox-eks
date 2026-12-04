"""Untrusted-code runner: the textbook isolated-sandbox workload.

POST /run   body = Python source; executes it in a subprocess with a timeout and
            rlimits, returns stdout/stderr/exit code as JSON.
GET  /info  what the pod sees: kernel, boot id, DMI product, CPUs, memory.
GET  /healthz

The rlimits are hygiene, not the security boundary. The boundary is the Nitro
Sandbox: this pod has its own guest kernel and a hardware-enforced VM edge, so
a kernel exploit from submitted code lands in a throwaway microVM, not on the
node. NetworkPolicy blocks all egress on top of that.
"""

import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 64 * 1024
TIMEOUT_S = 5


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError as e:
        return f"<{e.strerror}>"


def info():
    return {
        "hostname": platform.node(),
        "kernel": platform.release(),
        "proc_version": read("/proc/version"),
        "boot_id": read("/proc/sys/kernel/random/boot_id"),
        "dmi_product_name": read("/sys/class/dmi/id/product_name"),
        "cpus": os.cpu_count(),
        "mem_total": read("/proc/meminfo").splitlines()[0] if os.path.exists("/proc/meminfo") else None,
        "block_devices": sorted(os.listdir("/sys/block")) if os.path.isdir("/sys/block") else [],
    }


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT_S, TIMEOUT_S))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 2**20, 512 * 2**20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2**20, 2**20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
    os.setsid()


def run(code):
    with tempfile.TemporaryDirectory(dir="/tmp") as work:
        try:
            p = subprocess.run(
                [sys.executable, "-I", "-c", code],
                cwd=work,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": work},
                capture_output=True,
                timeout=TIMEOUT_S,
                preexec_fn=limits,
            )
            return {"exit_code": p.returncode, "stdout": p.stdout.decode(errors="replace")[-8000:],
                    "stderr": p.stderr.decode(errors="replace")[-8000:]}
        except subprocess.TimeoutExpired:
            return {"exit_code": None, "error": f"timed out after {TIMEOUT_S}s"}


class Handler(BaseHTTPRequestHandler):
    def _json(self, code, body):
        data = json.dumps(body, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        if self.path == "/healthz":
            return self._json(200, {"ok": True})
        if self.path == "/info":
            return self._json(200, info())
        return self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path != "/run":
            return self._json(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            return self._json(413, {"error": f"body must be 1..{MAX_BODY} bytes"})
        code = self.rfile.read(n).decode(errors="replace")
        return self._json(200, run(code))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
