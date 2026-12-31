import base64
import http.client
import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CHAIN = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]).resolve()
STATE = Path(".reel/local/state.json")
HOST = "127.0.0.1"


def check(ok, label):
    if not ok:
        raise AssertionError(label)
    print("  ok ", label, flush=True)


def cli(*args, error=False, timeout=90):
    p = subprocess.run([BIN, "--json", *args], stdout=subprocess.PIPE, timeout=timeout)
    result = json.loads(p.stdout)
    if not isinstance(result, dict):
        raise AssertionError(f"{args}: expected one JSON object")
    if (p.returncode != 0) != error:
        raise AssertionError(f"{args}: exit {p.returncode}, {result.get('error', 'unexpected success')}")
    if error:
        return result["error"]
    return result


def steps():
    return json.loads(STATE.read_text())["steps"] if STATE.exists() else {}


@contextmanager
def node(port, cache):
    cookie = cache / "bombyx" / "reel" / f"rpc-{port}.cookie"
    proc = subprocess.Popen([BIN, "--json", "node", "--port", str(port)], stdout=subprocess.PIPE)
    try:
        if not select.select([proc.stdout], [], [], 180)[0]:
            raise TimeoutError("reel node did not announce readiness")
        ready = json.loads(proc.stdout.readline())
        yield cookie, ready["accounts"]
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
    check(proc.returncode == 0 and not cookie.exists(), "node stopped and removed its cookie")


class Relay(ThreadingHTTPServer):
    def __init__(self, port, cookie):
        super().__init__((HOST, 0), Request)
        self.port = port
        self.cookie = cookie
        self.mode = ""
        self.paused = threading.Event()
        self.release = threading.Event()
        self.accepted = []
        self.attempts = []
        self.changes = 0

    def forward(self, query):
        auth = base64.b64encode(self.cookie.read_bytes().strip()).decode()
        conn = http.client.HTTPConnection(HOST, self.port, timeout=15)
        try:
            conn.request("POST", "/", json.dumps(query),
                         {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
            return json.load(conn.getresponse())
        finally:
            conn.close()

    def rpc(self, method, *args):
        return self.forward({"jsonrpc": "2.0", "method": method, "params": args, "id": 1})["result"]

    def handle_rpc(self, req):
        m = req["method"]
        params = req["params"]
        if m == "sendrawtx":
            self.attempts.append(params[0])
            if self.mode == "signed":
                return self.block()
        if self.mode == "registry" and m == "getaccount":
            if steps().get("counter", {}).get("status") in ("confirmed", "final"):
                return self.block()
        response = self.forward(req)
        if m == "sendrawtx" and "result" in response:
            self.accepted.append(response["result"])
            if self.mode == "broadcast":
                return self.block()
        if self.mode == "simulation" and m == "simulatecall":
            result = response["result"]
            if result["ok"] is False and result["exit_code"] == 100:
                result.update(ok=True, exit_code=0, error=None)
                self.changes += 1
        if self.mode == "chain" and m == "getinfo" and steps().get("send", {}).get("status") == "signed":
            info = response["result"]
            info["chain_id"] = flip(info["chain_id"])
            self.changes += 1
        if self.mode == "genesis" and m == "getblockhash" and params == [0]:
            response["result"] = flip(response["result"])
            self.changes += 1
        return response

    def block(self):
        self.paused.set()
        if not self.release.wait(30):
            raise TimeoutError("interrupted command did not exit")

    def interrupt(self, mode, argv, inspect):
        self.mode = mode
        self.paused.clear()
        self.release.clear()
        p = subprocess.Popen([BIN, "--json", *argv], stdout=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 90
            while not self.paused.wait(0.1):
                if p.poll() is not None:
                    raise AssertionError(f"{mode}: exited before barrier: {p.stdout.read().decode()}")
                if time.monotonic() > deadline:
                    raise TimeoutError(f"no {mode} barrier")
            inspect(steps())
        finally:
            p.kill()
            p.wait()
            self.mode = ""
            self.release.set()
        check(p.returncode == -signal.SIGKILL, f"SIGKILL at {mode}")


class Request(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/" or self.headers.get("Authorization"):
            self.send_error(403)
            return
        query = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if query["method"] not in ("getinfo", "getblockhash", "getaccount", "getutxos", "getpolicy",
                                   "simulatecall", "gettx", "getreceipts", "txstatus", "sendrawtx"):
            self.send_error(403)
            return
        response = self.server.handle_rpc(query)
        if response is not None:
            body = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


def flip(value):
    return ("1" if value[0] == "0" else "0") + value[1:]


def check_flow(relay, direct, accounts):
    owner, recipient = (a["address"] for a in accounts[:2])
    url = f"http://{HOST}:{relay.server_port}"
    opts = ["--rpc", url]
    deploy = [*opts, "deploy", "counter"]
    call = [*opts, "call", "counter"]
    send = [*opts, "send", recipient, "1"]
    start = relay.rpc("getinfo")["height"]
    cli(*opts, "run", "--dry-run")
    check(not relay.attempts and not steps(), "dry run neither records nor sends transactions")

    def signed(records):
        tx = records.get("counter")
        check(tx and tx["status"] == "signed" and tx["raw"] == relay.attempts[-1], "persisted before broadcast")
        error = cli(*deploy, error=True, timeout=10)
        check("lock" in error.lower() or "another" in error.lower(), "concurrent writer rejected")

    relay.interrupt("signed", deploy, signed)
    tx = steps()["counter"]
    check(relay.rpc("txstatus", tx["txid"], tx["raw"])["status"] == "missing", "not sent before first kill")

    def registered(records):
        check(records["counter"]["txid"] == tx["txid"] and "counter.idl" not in records,
              "deployment confirmed before IDL registration")
        check(relay.attempts == [tx["raw"], tx["raw"]], "resent identical signed bytes")

    relay.interrupt("registry", deploy, registered)
    deployed = cli(*deploy)
    check(deployed["program"] and relay.accepted == [tx["txid"], steps()["counter.idl"]["txid"]],
          "exactly one deployment and registration")
    init = [*call, "init", "owner=$signer", "--deposit", "counter:min:40"]
    cli(*init)
    counter_id = cli(*opts, "show", "$counter")["id"]
    bump = [*call, "bump", "by=5"]
    sent = len(relay.attempts)
    sim = cli(*opts, "--key", "absent.json", "simulate", "counter", "bump", "by=5", "--signer", owner)
    check(sim["ok"] and len(sim.get("logs", [])) == 1 and sim["logs"][0].get("event") == "bumped",
          "simulation with explicit signer needs no wallet and decodes events")
    pda_out = cli(*opts, "pda", "counter", "text:counter", "id:" + owner)
    check(pda_out["pda"] == counter_id, "reel pda matches counter account")
    idl_out = cli(*opts, "idl", "counter")
    check(idl_out["name"] == "counter" and len(idl_out["instructions"]) >= 2, "reel idl inspects program")
    status_out = cli(*opts, "status")
    check(any(s["id"] == "counter" for s in status_out["steps"]), "reel status lists recorded steps")
    verify_out = cli(*opts, "verify", "counter")
    check(verify_out["matched"] is True, "reel verify matches on-chain bytecode")
    failed = cli(*bump, "--key", "dev:1", "--account", "counter=" + counter_id, error=True)
    check("NOT_OWNER" in failed and len(relay.attempts) == sent and "counter-bump" not in steps(),
          "failed simulation neither records nor sends a call")

    def broadcast(records):
        saved = records["counter-bump"]
        check(saved["status"] == "signed" and saved["txid"] == relay.accepted[-1], "broadcast before confirmation")

    relay.interrupt("broadcast", bump, broadcast)
    result = cli(*bump)
    check(result["txid"] == relay.accepted[-1] and result["receipt"]["ok"], "recovered successful bump")
    logs = cli(*opts, "logs", result["txid"])
    event = logs["receipt"]["logs"][0]
    check(event["event"] == "bumped" and event["fields"]["counter"] == counter_id
          and int(event["fields"]["value"]) == 5, "decoded bump for the expected counter")
    cli(*opts, "show", deployed["program"])
    check(len(cli(*opts, "run")["steps"]) == 3, "counter script resumed all steps")
    counter = cli(*opts, "show", "$counter")
    check(int.from_bytes(bytes.fromhex(counter["data_hex"])[32:40], "little") == 5, "counter incremented once")
    ids = [steps()[key]["txid"] for key in ("counter", "counter.idl", "counter-init", "counter-bump")]
    txids = []
    for height in range(start + 1, relay.rpc("getinfo")["height"] + 1):
        block = relay.rpc("getblock", height)
        txids.extend(block["txids"][len(block["mined"]):])
    check(ids == txids == relay.accepted, "one deployment, registration, init and bump on chain after rerun")
    prev = len(relay.attempts)
    again = cli(*bump)
    check(again["txid"] != result["txid"] and again["receipt"]["logs"][0]["fields"]["value"] == "10",
          "repeated call executes again")
    waited = cli(*bump, "--final", timeout=900)
    check(waited["txid"] == again["txid"] and waited["status"] == "final", "--final waits for the confirmed call")
    changed = cli(*call, "bump", "by=6")
    check(changed["receipt"]["logs"][0]["fields"]["value"] == "16" and len(relay.attempts) == prev + 2,
          "call with new arguments executes")
    prev = len(relay.attempts)
    unauthorized = [*bump, "--key", "dev:1", "--account", "counter=" + counter_id]
    relay.mode = "simulation"
    error = cli(*unauthorized, "--restart", "counter-bump", error=True)
    failed = steps()["counter-bump"]
    check(relay.changes == 1 and "NOT_OWNER" in error and failed["status"] == "failed"
          and relay.rpc("txstatus", failed["txid"])["status"] == "confirmed",
          "failed receipt overrides simulated success")
    relay.mode = ""
    error = cli(*unauthorized, error=True)
    check("NOT_OWNER" in error and steps()["counter-bump"] == failed and len(relay.attempts) == prev + 1,
          "repeating a failed call simulates again without broadcasting")
    prev = len(relay.attempts)
    relay.changes = 0
    relay.mode = "genesis"
    error = cli(*deploy, error=True)
    check(relay.changes and "reset" in error and len(relay.attempts) == prev, "changed genesis rejected")
    relay.mode = "chain"
    relay.changes = 0
    error = cli(*send, error=True)
    check(relay.changes and "chain_id" in error and len(relay.attempts) == prev, "chain ID checked before broadcast")
    pending = steps()["send"]
    relay.mode = ""
    error = cli(*opts, "send", recipient, "3", error=True)
    check("amount" in error and steps()["send"] == pending and len(relay.attempts) == prev,
          "unsettled payment blocks a different payment")
    with Path("reel.toml").open("a") as cfg:
        cfg.write(f'\n[networks.other]\nrpc = "{direct}"\nchain = "devnet"\nkey = "dev:0"\n')
    cli("--network", "other", "send", recipient, "2")
    check(relay.rpc("txstatus", pending["txid"], pending["raw"])["status"] == "conflicted",
          "independent payment spent original input")
    error = cli(*send, error=True)
    check(pending["txid"] in error and relay.attempts[prev:] == [pending["raw"]]
          and steps()["send"]["txid"] == pending["txid"], "node rejected original bytes without replacement")
    restarted = cli(*send, "--restart", "send")
    check(restarted["txid"] != pending["txid"], "explicit restart signed a fresh payment")
    before = int(cli(*opts, "balance", recipient)["balance_atoms"])
    repeated = cli(*send)
    after = int(cli(*opts, "balance", recipient)["balance_atoms"])
    check(repeated["txid"] != restarted["txid"] and after - before == 100_000_000, "repeated payment pays again")
    other = Path(".reel/other/state.json")
    saved = other.read_bytes()
    cli(*opts, "--reset")
    check(not steps() and other.read_bytes() == saved, "reset only removed local records")


def standards(relay, accounts, work):
    target = work / "standards"
    shutil.copytree(CHAIN / "contracts", target, ignore=shutil.ignore_patterns("target"))
    os.chdir(target)
    idl = Path("standards/brc1/brc1.idl.json")
    members = []
    for account in accounts[:3]:
        encoded = subprocess.check_output([
            CHAIN / "target/release/bombyxd", "contract", "encode", "--idl", idl,
            "--instruction", "init_account", "--arg", "owner=" + account["address"]
        ], text=True).strip()
        if not encoded.startswith("hex:01") or len(encoded) != 70:
            raise AssertionError("unexpected init_account encoding")
        members.append(encoded[6:])
    for template, out in (("accounts", "reel.toml"), ("standards", "deploy.toml")):
        text = (CHAIN / f"scripts/reel-{template}.toml.in").read_text()
        text = text.replace("{{recipient}}", accounts[1]["address"])
        Path(out).write_text(text.replace("{{members}}", "".join(members).ljust(512, "0")))
    opts = ["--rpc", f"http://{HOST}:{relay.server_port}"]
    sent = len(relay.attempts)
    script = Path("deploy.toml").read_text()
    invalid = [
        ('id = "transfer"', 'id = "deposit"', 'duplicate step ID'),
        ('call = "escrow"', 'call = "absent"', 'missing last program'),
        ('deploy = "bombyx_std_brc1"', 'call = "multisig"\ninstruction = "deposit"', 'forward reference'),
        ('maker_src = "source"', 'maker_src = "absent"', 'missing last account'),
        ('want_kind = 0', 'want_kind = 256', 'out-of-range final argument'),
    ]
    for pattern, replacement, label in invalid:
        Path("invalid.toml").write_text(script.replace(pattern, replacement, 1))
        error = cli(*opts, "run", "--file", "invalid.toml", error=True)
        check("invalid.toml" in error and len(relay.attempts) == sent and not steps(),
              f"{label} rejected before signing or broadcasting")
    plan = cli(*opts, "run", "--dry-run")
    check(len(plan["steps"]) == 11 and len(relay.attempts) == sent and
          all("not run" in x["simulation"] for x in plan["steps"] if "call" in x),
          "standards dry run marked unsimulated calls and sent nothing")
    result = cli(*opts, "run", timeout=240)
    records = steps()
    check(len(result["steps"]) == 11 and len(records) == 14 and
          all(row["status"] in ("confirmed", "final") for row in records.values()),
          "three standard deployments, three IDLs and eight calls confirmed")
    cli(*opts, "run")
    check(len(relay.attempts) == sent + 14, "standards rerun did not broadcast again")
    views = {k: cli(*opts, "show", "$" + k) for k in ("mint", "source", "recipient", "vault", "offer", "holder")}
    data = {k: bytes.fromhex(v["data_hex"]) for k, v in views.items()}

    def amount(name, offset):
        return int.from_bytes(data[name][offset:offset + 8], "little")

    check(amount("mint", 33) == 1000 and [amount(n, 65) for n in ("source", "recipient", "holder")] == [300, 400, 300],
          "1000 tokens split between source, recipient and escrow holder")
    check(data["vault"][1:3] == bytes([2, 3]) and data["vault"][84:] == bytes.fromhex("".join(members))
          and int(views["vault"]["balance_atoms"]) == 1_580_000, "funded 2-of-3 vault")
    check(amount("offer", 129) == 300 and amount("offer", 170) == 50_000_000
          and int(views["offer"]["balance_atoms"]) == 619_000
          and int(views["holder"]["balance_atoms"]) == 477_000, "escrow terms and storage deposits")


def main(work):
    os.environ["XDG_CACHE_HOME"] = str(work)
    os.chdir(work)
    cli("init", "counter", "--sdk-path", CHAIN)
    os.chdir("counter")
    check(cli("test", timeout=600)["tests"] == "passed", "sandbox tests")
    for lang in ("ts", "py"):
        out = Path(f"counter.{lang}")
        cli("gen", "--lang", lang, "--out", out)
        check(out.stat().st_size > 0, "generated " + lang)
    with socket.create_server((HOST, 0)) as sock:
        port = sock.getsockname()[1]
    direct = f"http://{HOST}:{port}"
    with node(port, work) as (cookie, accounts):
        check(len(accounts) == 10 and all(int(a["balance_atoms"]) >= 10_000_000_000 and a["utxos"] >= 10
                                         for a in accounts), "ten funded test accounts")
        listed = cli("--rpc", direct, "accounts")
        check(listed["accounts"] == accounts, "local RPC account table matches node output")
        cli("--rpc", direct, "balance")
        with Relay(port, cookie) as relay:
            threading.Thread(target=relay.serve_forever, daemon=True).start()
            try:
                check_flow(relay, direct, accounts)
                standards(relay, accounts, work)
                os.chdir(work / "counter")
            finally:
                relay.shutdown()
    with node(port, work):
        error = cli("--network", "other", "send", accounts[1]["address"], "2", error=True)
        check("reset" in error, "rebuilt local node rejected old records")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        try:
            main(Path(temp))
        finally:
            os.chdir(CHAIN)
    print("DEVNET-REEL PASS")
