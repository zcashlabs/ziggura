"""Run the Zig node, manage its lifetime and issue authenticated RPC calls."""
import base64
import contextlib
import http.client
import json
import re
import select
import stat
import subprocess
import time


HOST = "127.0.0.1"
LIMIT = 25
READY = re.compile(r"daemon 127\.0\.0\.1 p2p (\d+) rpc (\d+) cookie (\.ziggura-rpc-[a-f0-9]+) quic (\d+) ([a-f0-9]{64})")


def run(binary, command, chain, *args, check=True, network="regtest"):
    result = subprocess.run(
        [binary, command, network, chain, *map(str, args)],
        capture_output=True, text=True, timeout=LIMIT,
    )
    if check and result.returncode:
        raise RuntimeError(f"{command} failed ({result.returncode}) {result.stderr[-2000:]}")
    if not check and result.returncode == 0:
        raise AssertionError(f"{command} succeeded unexpectedly")
    return result.stdout


class Rpc:
    def __init__(self, process, chain, startup_limit=LIMIT):
        self.process = process
        if not select.select([process.stdout], [], [], startup_limit)[0]:
            raise TimeoutError("no announcement")
        line = process.stdout.readline().strip()
        match = READY.fullmatch(line)
        if not match:
            raise RuntimeError(f"bad announcement {line!r}")
        self.peer = int(match[1])
        self.port = int(match[2])
        self.path = chain.parent / match[3]
        self.udp = int(match[4])
        self.node_id = match[5]
        assert stat.S_IMODE(self.path.stat().st_mode) == 0o600
        self.auth = "Basic " + base64.b64encode(self.path.read_bytes()).decode()

    def post(self, method, params=(), auth=None, notify=False, expected=200):
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            body["id"] = 42
        conn = http.client.HTTPConnection(HOST, self.port, timeout=LIMIT)
        try:
            headers = {"Content-Type": "application/json"}
            if auth != "":
                headers["Authorization"] = self.auth if auth is None else auth
            conn.request("POST", "/", json.dumps(body), headers)
            reply = conn.getresponse()
            raw = reply.read()
            assert reply.status == expected, (method, reply.status, raw[:200])
            if expected not in (200, 500):
                return None
            value = json.loads(raw)
            assert value["id"] == body["id"]
            return value
        finally:
            conn.close()

    def call(self, method, *params):
        obj = self.post(method, params)
        if obj.get("error"):
            raise RuntimeError(f"{method} returned {obj['error']}")
        return obj["result"]

    def wait_tip(self, target):
        end = time.monotonic() + LIMIT
        while time.monotonic() < end:
            if self.call("getbestblockhash") == target:
                return
            time.sleep(0.05)
        raise TimeoutError(f"wanted tip {target}, got {self.call('getblockchaininfo')}")


@contextlib.contextmanager
def serve(binary, chain, upstream=0, network="regtest", seeds=(), port=0, discover=False,
          *, workers=None, startup_limit=LIMIT, propagate=False, extra_args=(),
          start_new_session=False):
    """Set start_new_session when the supervisor handles terminal interrupts for the node."""
    command = [binary]
    if workers is not None:
        command.extend(["--workers", str(workers)])
    command.extend(["daemon", network, chain, str(port), "0", "0", str(upstream), *seeds])
    if propagate:
        command.append("--propagate")
    if discover:
        command.append("--discover")
    command.extend(map(str, extra_args))
    node = None
    with subprocess.Popen(command, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True,
                          start_new_session=start_new_session) as process:
        try:
            node = Rpc(process, chain, startup_limit)
            yield node
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                trace, errors = process.communicate(timeout=LIMIT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if process.returncode:
                raise RuntimeError(f"daemon exit {process.returncode} {trace} {errors[-2000:]}")
            assert node is None or not node.path.exists(), "cookie left after normal stop"
            assert "shutdown " in trace, trace
