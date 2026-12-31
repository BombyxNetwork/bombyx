#!/usr/bin/env python3

import hashlib
import importlib.util
import json
import unicodedata
import sys
from pathlib import Path

FORMAT = "bombyx-vectors/1"
TX_V1 = 1
MAX_AMOUNT = 1_000_000_000 * 100_000_000
U64_MAX = (1 << 64) - 1
PK_LEN, SIG_LEN, ALG = 1952, 3309, 0x03
POLICY_LEN = 2 + PK_LEN
MAX_KEYS = 7
MAX_TX_BYTES, MAX_INPUTS, MAX_OUTPUTS, MAX_COINBASE_OUTPUTS = 1 << 20, 1_000, 4_000, 256
MAX_CODE, MAX_CALL_DATA, MAX_CALL_ACCOUNTS = 512 * 1024, 16 * 1024, 31


class Fail(Exception):
    pass


def H(tag: str, data: bytes) -> bytes:
    t = tag.encode()
    return hashlib.sha384(bytes([len(t)]) + t + data).digest()


def H32(tag: str, data: bytes) -> bytes:
    t = tag.encode()
    return hashlib.sha256(bytes([len(t)]) + t + data).digest()


def le(n: int, w: int) -> bytes:
    return n.to_bytes(w, "little")


def unhex(s, n=None, what="hex") -> bytes:
    if not isinstance(s, str) or len(s) % 2 or any(c not in "0123456789abcdef" for c in s):
        raise Fail(f"{what}: not lowercase hex")
    b = bytes.fromhex(s)
    if n is not None and len(b) != n:
        raise Fail(f"{what}: {len(b)} bytes, expected {n}")
    return b


def dec(s, what="u64", maximum=U64_MAX) -> int:
    if not isinstance(s, str) or not s or any(c not in "0123456789" for c in s) or (len(s) > 1 and s[0] == "0"):
        raise Fail(f"{what}: {s!r} is not a canonical decimal string")
    v = int(s)
    if v > maximum:
        raise Fail(f"{what}: {v} exceeds {maximum}")
    return v


def Struct(*f): return ("struct", f)
def Opt(s): return ("opt", s)
def List(s, m): return ("list", s, m)
def Union(key, *vs): return ("union", key, {n: (t, f) for n, t, f in vs})


HASH, ID, AMT, U64 = "hash", "id", "amt", "u64"
POLICY, SIG = ("bytes", POLICY_LEN, "policy"), ("bytes", SIG_LEN, "sig")
PREV = Struct(("txid", HASH), ("index", "u16"))
TERMS = Struct(("customer", ID), ("provider", ID), ("gateway", ID), ("arbitrator", ID),
               ("budget", AMT), ("bond_required", AMT), ("dispute_deposit", AMT), ("max_penalty", AMT),
               ("challenge_blocks", "u32"), ("review_blocks", "u32"), ("arb_blocks", "u32"))
CLOSING = Struct(("cumulative", AMT), ("seq", U64), ("deadline", U64))
PENDING = Struct(("seq", U64), ("cumulative", AMT), ("price", AMT), ("input_commitment", HASH),
                 ("result_commitment", HASH), ("review_deadline", U64), ("arb_deadline", Opt(U64)))
LOCK = Union("type",
             ("pay", 0, [("address", ID)]),
             ("bond", 1, [("provider", ID), ("order", Opt(HASH))]),
             ("timed", 3, [("address", ID), ("unlock", U64)]),
             ("escrow", 2, [("order_id", HASH), ("terms", TERMS), ("settled", AMT), ("seq", U64),
                            ("penalty", AMT), ("closing", Opt(CLOSING)), ("pending", Opt(PENDING))]))
OUTPUT = Struct(("value", AMT), ("lock", LOCK))
AUTH = Struct(("policy", POLICY), ("signature", SIG))
RECEIPT = Struct(("seq", U64), ("cumulative", AMT), ("auth", AUTH))
BATCH = Struct(("seq", U64), ("cumulative", AMT), ("price", AMT), ("deliver_by", U64),
               ("input_commitment", HASH), ("auth", AUTH))
ACTION = Union("type",
               ("checkpoint", 0, [("receipt", RECEIPT), ("provider", AUTH)]),
               ("coop_close", 1, [("cumulative", AMT), ("customer", AUTH), ("provider", AUTH)]),
               ("start_close", 2, [("initiator", ("enum", ("customer", "provider"))), ("auth", AUTH),
                                   ("receipt", Opt(RECEIPT)), ("anchor", U64)]),
               ("challenge", 3, [("receipt", RECEIPT), ("provider", AUTH)]),
               ("finalize", 4, []),
               ("deliver", 5, [("batch", BATCH), ("result_commitment", HASH), ("gateway", AUTH),
                               ("provider", AUTH), ("receipt", Opt(RECEIPT)), ("anchor", U64)]),
               ("dispute", 6, [("auth", AUTH), ("anchor", U64)]),
               ("ruling", 7, [("for_provider", "bool"), ("penalty", AMT), ("auth", AUTH)]),
               ("expire", 8, []))
CALL = Struct(("program", ID),
              ("accounts", List(Struct(("id", ID), ("writable", "bool")), MAX_CALL_ACCOUNTS)),
              ("data", ("bytes", MAX_CALL_DATA, None)),
              ("deposit", Opt(Struct(("account", "u8"), ("amount", AMT)))),
              ("gas_limit", U64), ("gas_price", U64))
OUTS = List(OUTPUT, MAX_OUTPUTS)
INS = ("ins", MAX_INPUTS)
TX = Union("kind",
           ("coinbase", 0, [("height", U64), ("outputs", List(OUTPUT, MAX_COINBASE_OUTPUTS))]),
           ("transfer", 1, [("inputs", INS), ("outputs", OUTS)]),
           ("order", 2, [("escrow_in", PREV), ("bond_in", Opt(PREV)), ("action", ACTION),
                         ("funding", INS), ("outputs", OUTS)]),
           ("deploy", 3, [("funding", INS), ("code", ("bytes", MAX_CODE, None)), ("salt", Opt(Struct(("authority", ID), ("salt", ID)))), ("outputs", OUTS)]),
           ("call", 4, [("funding", INS), ("call", CALL), ("outputs", OUTS)]))
UINT_W = {"u8": 1, "u16": 2, "u32": 4}


def check_bytes_kind(b: bytes, kind, what):
    if kind == "policy" and (len(b) != POLICY_LEN or b[:2] != bytes([0x01, ALG])):
        raise Fail(f"{what}: policy must be 01 03 ‖ {PK_LEN}-byte key")
    if kind == "sig" and len(b) != SIG_LEN:
        raise Fail(f"{what}: signature must be {SIG_LEN} bytes")


def keys_exact(v, names, what):
    if not isinstance(v, dict) or set(v) != set(names):
        raise Fail(f"{what}: keys {sorted(v) if isinstance(v, dict) else v!r}, expected {sorted(names)}")


def enc(spec, v, out: bytearray, wit: list, what="value"):
    if spec == HASH:
        out += unhex(v, 48, what)
    elif spec == ID:
        out += unhex(v, 32, what)
    elif isinstance(spec, str) and spec in UINT_W:
        if type(v) is not int or not 0 <= v < 1 << (8 * UINT_W[spec]):
            raise Fail(f"{what}: {v!r} is not a {spec}")
        out += le(v, UINT_W[spec])
    elif spec in (U64, AMT):
        out += le(dec(v, what, MAX_AMOUNT if spec == AMT else U64_MAX), 8)
    elif spec == "bool":
        if type(v) is not bool:
            raise Fail(f"{what}: {v!r} is not a boolean")
        out.append(int(v))
    elif spec[0] == "bytes":
        b = unhex(v, None, what)
        if len(b) > spec[1]:
            raise Fail(f"{what}: {len(b)} bytes exceeds {spec[1]}")
        check_bytes_kind(b, spec[2], what)
        out += le(len(b), 4) + b
    elif spec[0] == "enum":
        if v not in spec[1]:
            raise Fail(f"{what}: {v!r} not in {spec[1]}")
        out.append(spec[1].index(v))
    elif spec[0] == "opt":
        out.append(v is not None)
        if v is not None:
            enc(spec[1], v, out, wit, what)
    elif spec[0] in ("list", "ins"):
        if not isinstance(v, list) or len(v) > spec[-1]:
            raise Fail(f"{what}: expected a list of at most {spec[-1]}")
        out += le(len(v), 2)
        for i, x in enumerate(v):
            if spec[0] == "ins":
                ref = isinstance(x, dict) and "policy" not in x
                keys_exact(x, ("txid", "index", "sigs") if ref else ("txid", "index", "policy", "signature"), f"{what}[{i}]")
                enc(PREV, {"txid": x["txid"], "index": x["index"]}, out, wit, f"{what}[{i}]")
                wit.append({"sigs": x["sigs"]} if ref else {"policy": x["policy"], "signature": x["signature"]})
            else:
                enc(spec[1], x, out, wit, f"{what}[{i}]")
    elif spec[0] == "struct":
        keys_exact(v, [n for n, _ in spec[1]], what)
        for n, s in spec[1]:
            enc(s, v[n], out, wit, f"{what}.{n}")
    elif spec[0] == "union":
        key, variants = spec[1], spec[2]
        if not isinstance(v, dict) or v.get(key) not in variants:
            raise Fail(f"{what}: unknown {key} {v.get(key) if isinstance(v, dict) else v!r}")
        tag, fields = variants[v[key]]
        keys_exact(v, [key] + [n for n, _ in fields], what)
        out.append(tag)
        enc(("struct", fields), {n: v[n] for n, _ in fields}, out, wit, f"{what}<{v[key]}>")
    else:
        raise AssertionError(spec)


class Reader:
    def __init__(self, b: bytes):
        self.b, self.pos, self.ins = b, 0, []

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.b):
            raise Fail("unexpected end of input")
        self.pos += n
        return self.b[self.pos - n:self.pos]

    def uint(self, w: int) -> int:
        return int.from_bytes(self.take(w), "little")

    def flag(self, what) -> bool:
        f = self.uint(1)
        if f > 1:
            raise Fail(f"{what}: flag byte {f} (only 0/1)")
        return f == 1

    def finish(self):
        if self.pos != len(self.b):
            raise Fail(f"{len(self.b) - self.pos} trailing bytes")


def dcd(spec, r: Reader, what="value"):
    if spec == HASH:
        return r.take(48).hex()
    if spec == ID:
        return r.take(32).hex()
    if isinstance(spec, str) and spec in UINT_W:
        return r.uint(UINT_W[spec])
    if spec in (U64, AMT):
        v = r.uint(8)
        if spec == AMT and v > MAX_AMOUNT:
            raise Fail(f"{what}: amount {v} exceeds MAX_AMOUNT")
        return str(v)
    if spec == "bool":
        return r.flag(what)
    if spec[0] == "bytes":
        n = r.uint(4)
        if n > spec[1]:
            raise Fail(f"{what}: length {n} exceeds {spec[1]}")
        b = r.take(n)
        check_bytes_kind(b, spec[2], what)
        return b.hex()
    if spec[0] == "enum":
        i = r.uint(1)
        if i >= len(spec[1]):
            raise Fail(f"{what}: enum value {i}")
        return spec[1][i]
    if spec[0] == "opt":
        return dcd(spec[1], r, what) if r.flag(what) else None
    if spec[0] in ("list", "ins"):
        n = r.uint(2)
        if n > spec[-1]:
            raise Fail(f"{what}: count {n} exceeds {spec[-1]}")
        items = [dcd(PREV if spec[0] == "ins" else spec[1], r, f"{what}[{i}]") for i in range(n)]
        if spec[0] == "ins":
            r.ins += items
        return items
    if spec[0] == "struct":
        return {n: dcd(s, r, f"{what}.{n}") for n, s in spec[1]}
    if spec[0] == "union":
        tag = r.uint(1)
        for name, (t, fields) in spec[2].items():
            if t == tag:
                return {spec[1]: name, **dcd(("struct", fields), r, f"{what}<{name}>")}
        raise Fail(f"{what}: unknown {spec[1]} tag {tag}")
    raise AssertionError(spec)


def encode(spec, v, what="value") -> bytes:
    out = bytearray()
    enc(spec, v, out, [], what)
    return bytes(out)


def decode(spec, b: bytes, what="value"):
    r = Reader(b)
    v = dcd(spec, r, what)
    r.finish()
    return v


def encode_tx(v, what="tx"):
    out, wit = bytearray([TX_V1]), []
    enc(TX, v, out, wit, what)
    stripped = bytes(out)
    for w in wit:
        if "policy" in w:
            enc(AUTH, w, out, [], f"{what}.witness")
            continue
        sigs = w["sigs"]
        if not isinstance(sigs, list) or not 1 <= len(sigs) <= MAX_KEYS:
            raise Fail(f"{what}.witness: reference takes 1..={MAX_KEYS} signatures")
        out += le(0, 4) + bytes([len(sigs)])
        for s in sigs:
            keys_exact(s, ("key_index", "signature"), f"{what}.witness.sigs")
            enc("u8", s["key_index"], out, [], f"{what}.witness.key_index")
            enc(SIG, s["signature"], out, [], f"{what}.witness.signature")
    return bytes(out), stripped


def decode_tx(b: bytes):
    if len(b) > MAX_TX_BYTES:
        raise Fail("transaction too large")
    r = Reader(b)
    if r.uint(1) != TX_V1:
        raise Fail("tx version")
    tx = dcd(TX, r, "tx")
    stripped_len = r.pos
    for i in r.ins:
        if r.b[r.pos:r.pos + 4] != bytes(4):
            i.update(dcd(AUTH, r, "witness"))
            continue
        r.take(4)
        c = r.uint(1)
        if not 1 <= c <= MAX_KEYS:
            raise Fail(f"witness: reference signature count {c} not in 1..={MAX_KEYS}")
        i["sigs"] = [{"key_index": r.uint(1), "signature": dcd(SIG, r, "witness.signature")} for _ in range(c)]
    r.finish()
    return tx, stripped_len


def _load_address_text():
    spec = importlib.util.spec_from_file_location("address_text", Path(__file__).with_name("address_text.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AT = _load_address_text()
NET_OF_HRP = {h: n for n, h in AT.HRP.items()}


def addr_from_text(s: str):
    if len(s) > 90:
        raise Fail("length: text longer than 90")
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        raise Fail("charset: invalid character")
    if s.lower() != s and s.upper() != s:
        raise Fail("case: mixed upper and lower case")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        raise Fail("separator: missing separator, empty prefix or short checksum")
    hrp = s[:pos]
    if any(c not in AT.CHARSET for c in s[pos + 1:]):
        raise Fail("charset: invalid data character")
    data = [AT.CHARSET.index(c) for c in s[pos + 1:]]
    if AT.polymod(AT.hrp_expand(hrp) + data) != AT.BECH32M_CONST:
        raise Fail("checksum: Bech32m checksum mismatch")
    if hrp not in NET_OF_HRP:
        raise Fail(f"prefix: unknown prefix {hrp!r}")
    data = data[:-6]
    if not data or data[0] != 0:
        raise Fail("version: text version must be 0")
    if len(data) - 1 != 52:
        raise Fail(f"length: {len(data) - 1} data characters, expected 52")
    acc = 0
    for d in data[1:]:
        acc = (acc << 5) | d
    if acc & 0xF:
        raise Fail("padding: non-zero padding bits")
    return NET_OF_HRP[hrp], (acc >> 4).to_bytes(32, "big")


WHY_CODE = {"bad checksum": "checksum", "mixed case": "case", "unknown prefix": "prefix",
            "truncated": "checksum", "empty": "separator", "bech32 (not m) checksum": "checksum",
            "text version 1": "version", "non-zero padding": "padding", "31-byte payload": "length",
            "48-byte payload": "length"}


class Ck:
    def __init__(self):
        self.n = 0

    def eq(self, got, want, what):
        if got != want:
            g, w = (x.hex() if isinstance(x, bytes) else x for x in (got, want))
            raise Fail(f"{what}: file has {str(w)[:120]!r}, recomputed {str(g)[:120]!r}")
        self.n += 1

    def rejects(self, fn, what, code=None):
        try:
            fn()
        except Fail as e:
            if code and not str(e).startswith(code + ":"):
                raise Fail(f"{what}: rejected for the wrong reason ({e}); expected {code}")
            self.n += 1
            return
        raise Fail(f"{what}: accepted, but must be rejected")


def check_texts(ck, addr: bytes, texts, what):
    for net in ("main", "test", "dev"):
        ck.eq(AT.encode(net, addr), texts[net], f"{what}.text.{net}")
        ck.eq(addr_from_text(texts[net]), (net, addr), f"{what}.text.{net} decode")


def check_address(f, ck, _):
    for c in f["chain_ids"]:
        ck.eq(H("bombyx/v1/chain-id", c["network"].encode()).hex(), c["chain_id"], f"chain_id {c['network']}")
    for i, c in enumerate(f["tagged_hash"]):
        ck.eq(H(c["tag"], unhex(c["data"])).hex(), c["hash"], f"tagged_hash[{i}]")
    for i, c in enumerate(f["tagged_hash32"]):
        ck.eq(H32(c["tag"], unhex(c["data"])).hex(), c["hash"], f"tagged_hash32[{i}]")
    for p in f["policies"]:
        pol = unhex(p["policy"], POLICY_LEN, f"policy {p['name']}")
        ck.eq(pol[:2], bytes([0x01, ALG]), f"policy {p['name']} prefix")
        addr = H32("bombyx/v1/address32", pol)
        ck.eq(addr.hex(), p["address"], f"address {p['name']}")
        check_texts(ck, addr, p["text"], p["name"])
    for a in f["addresses"]:
        check_texts(ck, unhex(a["address"], 32), a["text"], a["name"])
    for c in f["invalid_text"]:
        ck.rejects(lambda: addr_from_text(c["text"]), f"invalid_text {c['why']!r}", WHY_CODE.get(c["why"]))
        if c["why"] == "bech32 (not m) checksum":
            s = c["text"]
            pos = s.rfind("1")
            ck.eq(AT.polymod(AT.hrp_expand(s[:pos]) + [AT.CHARSET.index(x) for x in s[pos + 1:]]), 1,
                  "bech32 constant")
    alice = next(p for p in f["policies"] if p["name"] == "alice")
    ck.eq(addr_from_text(f["uppercase_valid"]), ("dev", unhex(alice["address"])), "uppercase_valid")


def check_tx(f, ck, _):
    names = [t["name"] for t in f["txs"]]
    ck.eq(len(set(names)), len(names), "unique tx names")
    for t in f["txs"]:
        w = f"tx {t['name']}"
        full, stripped = encode_tx(t["decoded"], w)
        ck.eq(full.hex(), t["hex"], f"{w}: encoding")
        ck.eq(len(stripped), t["stripped_len"], f"{w}: stripped_len")
        ck.eq(full[:t["stripped_len"]], stripped, f"{w}: stripped prefix")
        ck.eq(H("bombyx/v1/tx-id", stripped).hex(), t["txid"], f"{w}: txid")
        ck.eq(H("bombyx/v1/wtx-id", full).hex(), t["wtxid"], f"{w}: wtxid")
        ck.eq(decode_tx(unhex(t["hex"])), (t["decoded"], t["stripped_len"]), f"{w}: strict decode")


def check_sighash(f, ck, files):
    chain = H("bombyx/v1/chain-id", f["network"].encode())
    ck.eq(chain.hex(), f["chain_id"], "chain_id")
    txs = {t["name"]: t["decoded"] for t in files["tx.json"]["txs"]}
    for i, c in enumerate(f["cases"]):
        w = f"case[{i}] {c['tx']}#{c['input_index']}"
        tx = txs[c["tx"]]
        signed = {"transfer": "inputs"}.get(tx["kind"], "funding")
        ck.eq(len(c["spent"]), len(tx[signed]), f"{w}: spent count = signed inputs")
        if not 0 <= c["input_index"] < len(c["spent"]):
            raise Fail(f"{w}: input_index out of range")
        spent = [encode(OUTPUT, o, f"{w}.spent") for o in c["spent"]]
        ck.eq([s.hex() for s in spent], c["spent_hex"], f"{w}: spent_hex")
        ck.eq([decode(OUTPUT, s) for s in spent], c["spent"], f"{w}: spent decode")
        msg = chain + encode_tx(tx)[1] + le(len(spent), 2) + b"".join(spent) + le(c["input_index"], 2)
        ck.eq(H("bombyx/v1/sighash", msg).hex(), c["sighash"], f"{w}: sighash")


AUTH_KINDS = {
    "receipt": (None, [("seq", U64), ("cumulative", AMT)]),
    "checkpoint": (b"P", [("seq", U64), ("cumulative", AMT)]),
    "challenge": (b"H", [("seq", U64), ("cumulative", AMT)]),
    "batch": (b"B", [("seq", U64), ("cumulative", AMT), ("price", AMT), ("deliver_by", U64), ("input", HASH)]),
    "close": (b"C", [("cumulative", AMT)]),
    "start": (b"S", [("party", "party")]),
    "avail": (b"A", [("seq", U64), ("result", HASH)]),
    "deliver": (b"L", [("seq", U64), ("cumulative", AMT), ("price", AMT), ("deliver_by", U64), ("input", HASH), ("result", HASH)]),
    "dispute": (b"D", [("seq", U64)]),
    "ruling": (b"R", [("seq", U64), ("for_provider", "flag"), ("penalty", AMT)]),
}


def auth_digest(chain: bytes, order: bytes, kind: str, fields: dict) -> bytes:
    if kind not in AUTH_KINDS:
        raise Fail(f"unknown authorization kind {kind!r}")
    tag, spec = AUTH_KINDS[kind]
    if kind == "start" and isinstance(fields, dict) and ("seq" in fields or "cumulative" in fields):
        if fields.get("party") != "provider":
            raise Fail("start receipt fields are only valid for provider")
        spec = [("party", "party"), ("seq", U64), ("cumulative", AMT)]
    elif kind == "deliver" and isinstance(fields, dict) and ("receipt_seq" in fields or "receipt_cumulative" in fields):
        spec = [("seq", U64), ("cumulative", AMT), ("price", AMT), ("deliver_by", U64), ("input", HASH), ("result", HASH), ("receipt_seq", U64), ("receipt_cumulative", AMT)]
    keys_exact(fields, [n for n, _ in spec], f"{kind} fields")
    body = b""
    for n, t in spec:
        v = fields[n]
        if t in (U64, AMT):
            body += le(dec(v, n, MAX_AMOUNT if t == AMT else U64_MAX), 8)
        elif t == HASH:
            body += unhex(v, 48, n)
        elif t == "flag":
            if v not in ("0", "1"):
                raise Fail(f"{n}: {v!r} is not 0/1")
            body += bytes([int(v)])
        elif v not in ("customer", "provider"):
            raise Fail(f"party: {v!r}")
    if tag is None:
        return H("bombyx/v1/receipt", chain + order + body)
    return H("bombyx/v1/order-msg", chain + order + tag + body)


def check_auth(f, ck, _):
    chain = H("bombyx/v1/chain-id", f["network"].encode())
    ck.eq(chain.hex(), f["chain_id"], "chain_id")
    o = f["order_id"]
    terms = encode(TERMS, o["terms"], "terms")
    ck.eq(terms.hex(), o["terms_hex"], "terms_hex")
    ck.eq(decode(TERMS, terms), o["terms"], "terms decode")
    first = encode(PREV, o["first_input"], "first_input")
    order = H("bombyx/v1/order-id", terms + first)
    ck.eq(order.hex(), o["order_id"], "order_id")
    esc = decode(LOCK, unhex(f["escrow_hex"]), "escrow")
    ck.eq(encode(LOCK, esc).hex(), f["escrow_hex"], "escrow_hex re-encode")
    ck.eq((esc["type"], esc["order_id"], esc["terms"]), ("escrow", o["order_id"], o["terms"]), "escrow order/terms")
    for i, m in enumerate(f["messages"]):
        ck.eq(auth_digest(chain, order, m["kind"], m["fields"]).hex(), m["message"], f"messages[{i}] {m['kind']}")
    fl = f["file"]
    lines = fl["text"].split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != "bombyx-auth v1":
        raise Fail("file.text: missing 'bombyx-auth v1' header")
    kv = {}
    for ln in lines[1:]:
        k, sep, v = ln.partition(" ")
        if not sep or k in kv:
            raise Fail(f"file.text: bad or duplicate line {ln[:40]!r}")
        kv[k] = v
    kind, ordr, auth_line = kv.pop("kind"), kv.pop("order"), kv.pop("auth")
    canon = f"bombyx-auth v1\nkind {kind}\norder {ordr}\n" + "".join(f"{k} {kv[k]}\n" for k in sorted(kv))
    ck.eq(fl["text"], canon + f"auth {auth_line}\n", "file.text canonical form")
    ck.eq(ordr, o["order_id"], "file order")
    ck.eq(auth_line, fl["auth_hex"], "file auth line = auth_hex")
    ab = unhex(fl["auth_hex"], None, "auth_hex")
    ck.eq((ab[:4], ab[4 + POLICY_LEN:8 + POLICY_LEN], len(ab)),
          (le(POLICY_LEN, 4), le(SIG_LEN, 4), 8 + POLICY_LEN + SIG_LEN), "auth_hex layout")
    auth = decode(AUTH, ab, "auth_hex")
    ck.eq(encode(AUTH, auth), ab, "auth_hex re-encode")
    ck.eq(H32("bombyx/v1/address32", unhex(auth["policy"])).hex(), fl["signer"], "file signer = H32(ADDRESS, policy)")
    ck.eq(auth_digest(chain, order, kind, kv).hex(), fl["message"], "file message")


def idl_type(s):
    fixed = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "bool": 1, "id": 32}
    if s in fixed:
        return (s, fixed[s])
    for p, mx in (("bytes", 255), ("array", 8192)):
        if isinstance(s, str) and s.startswith(p + "(") and s.endswith(")"):
            n = s[len(p) + 1:-1]
            if n and all(c in "0123456789" for c in n) and not (len(n) > 1 and n[0] == "0") and 1 <= int(n) <= mx:
                return (p, int(n))
    raise Fail(f"idl: bad type {s!r}")


def ident(s):
    return (isinstance(s, str) and 0 < len(s) <= 64 and s.isascii() and not s[0].isdigit()
            and all(c.isalnum() or c == "_" for c in s))


def idl_parse(text: str):
    if len(text.encode()) > 16 * 1024:
        raise Fail("idl: longer than 16 KiB")
    v = json.loads(text)
    if json.dumps(v, separators=(",", ":"), ensure_ascii=False) != text:
        raise Fail("idl: not in canonical form (key order / whitespace)")

    def obj(o, keys, what):
        keys_exact(o, keys, what)
        return o

    def name(o, what):
        if not ident(o["name"]):
            raise Fail(f"{what}: invalid name {o['name']!r}")
        return o["name"]

    def unique(xs, what):
        if len(set(xs)) != len(xs):
            raise Fail(f"idl: duplicate {what}")

    def fields(lst, what):
        return [(name(obj(x, ("name", "type"), what), what), idl_type(x["type"])) for x in lst]

    fmt = v.get("bombyx_idl") if isinstance(v, dict) else None
    if type(fmt) is not int or fmt not in (1, 2):
        raise Fail("idl: unsupported format version")
    top = ("bombyx_idl", "name", "version", "instructions") + (("accounts",) if fmt == 2 else ()) + ("events", "errors")
    m = obj(v, top, "idl")
    for k in ("name", "version"):
        s = m[k]
        if not (isinstance(s, str) and 0 < len(s) <= 64 and s.isascii() and all(c.isalnum() or c in "._+-" for c in s)):
            raise Fail(f"idl: invalid {k}")
    ixs = {}
    for ix in m["instructions"]:
        obj(ix, ("tag", "name", "accounts", "args"), "instruction")
        if type(ix["tag"]) is not int or not 0 <= ix["tag"] <= 255:
            raise Fail("instruction.tag: expected 0..=255")
        accts = [obj(a, ("name", "writable", "signer"), "account") for a in ix["accounts"]]
        if not all(ident(a["name"]) and type(a["writable"]) is bool and type(a["signer"]) is bool for a in accts):
            raise Fail("idl: bad account")
        args = fields(ix["args"], "arg")
        unique([a["name"] for a in accts] + [n for n, _ in args], "account/arg name")
        ixs[name(ix, "instruction")] = (ix["tag"], args)
    unique([ix["name"] for ix in m["instructions"]], "instruction name")
    unique([ix["tag"] for ix in m["instructions"]], "instruction tag")
    events = {}
    for e in m["events"]:
        n = name(obj(e, ("name", "topic", "fields"), "event"), "event")
        if len(n) > 8 or e["topic"] != n.encode().ljust(8, b"\0").hex():
            raise Fail(f"event {n}: topic does not match the name")
        fs = fields(e["fields"], "event field")
        unique([x for x, _ in fs], "event field")
        if any(t[0] == "bytes" for _, t in fs) or sum(t[1] for _, t in fs) > 1024:
            raise Fail(f"event {n}: fields must be fixed-size, ≤ 1 KiB")
        events[bytes.fromhex(e["topic"])] = (n, fs)
    unique([e["name"] for e in m["events"]], "event name")
    states = []
    for a in m.get("accounts", []):
        n = name(obj(a, ("name", "tag", "trailing", "fields"), "state"), "state")
        if not (a["tag"] is None or type(a["tag"]) is int and 0 <= a["tag"] <= 255) or type(a["trailing"]) is not bool:
            raise Fail(f"state {n}: bad tag or trailing")
        fs = fields(a["fields"], "state field")
        unique([x for x, _ in fs], "state field")
        states.append((n, a["tag"], a["trailing"], fs))
    unique([st[0] for st in states], "state name")
    for e in m["errors"]:
        obj(e, ("name", "code"), "error")
        name(e, "error")
        if type(e["code"]) is not int or not 100 <= e["code"] < 1 << 31:
            raise Fail("error.code: expected an integer >= 100")
    unique([e["name"] for e in m["errors"]], "error name")
    unique([e["code"] for e in m["errors"]], "error code")
    return ixs, events, states


def raw_hex(h):
    if len(h) % 2 or any(c not in "0123456789abcdefABCDEF" for c in h):
        raise Fail(f"format: bad hex {h!r}")
    return bytes.fromhex(h)


IDL_WHY = {"missing argument": "argument", "unknown argument": "argument", "sign": "decimal",
           "leading zero": "decimal", "empty": "decimal", "not decimal": "decimal", "u64 overflow": "range",
           "u8 overflow": "range", "bytes without hex:/text: prefix": "format", "bytes(32) too long": "size",
           "unknown instruction": "instruction"}


def idl_encode(ixs, ix_name, args: dict) -> bytes:
    if ix_name not in ixs:
        raise Fail(f"instruction: unknown instruction {ix_name!r}")
    tag, spec = ixs[ix_name]
    extra = set(args) - {n for n, _ in spec}
    if extra:
        raise Fail(f"argument: unknown argument {sorted(extra)}")
    out = bytearray([tag])
    for n, (t, w) in spec:
        if n not in args:
            raise Fail(f"argument: missing argument {n!r}")
        v = args[n]
        if t in ("u8", "u16", "u32", "u64"):
            if not v or any(c not in "0123456789" for c in v) or (len(v) > 1 and v[0] == "0"):
                raise Fail(f"decimal: {n}={v!r} is not a canonical decimal integer")
            if int(v) >= 1 << 8 * w:
                raise Fail(f"range: {n}={v} does not fit {t}")
            out += le(int(v), w)
        elif t == "bool":
            if v not in ("true", "false"):
                raise Fail(f"decimal: {n}: expected true or false")
            out.append(v == "true")
        elif t == "id":
            if len(v) != 64:
                raise Fail(f"format: {n}: bad id")
            out += raw_hex(v)
        else:
            if v.startswith("hex:"):
                b = raw_hex(v[4:])
            elif v.startswith("text:"):
                b = v[5:].encode()
            else:
                raise Fail(f"format: {n}: expected hex:<…> or text:<…>")
            if t == "bytes" and len(b) > w or t == "array" and len(b) != w:
                raise Fail(f"size: {n}: {len(b)} bytes does not fit {t}({w})")
            out += (bytes([len(b)]) if t == "bytes" else b"") + b
    return bytes(out)


def idl_decode_account(states, data: bytes):
    def size(t, w):
        return w + 1 if t == "bytes" else w

    def fits(st):
        _, tag, trailing, fs = st
        n = (tag is not None) + sum(size(t, w) for _, (t, w) in fs)
        return (len(data) == n or trailing and len(data) > n) and (tag is None or data[:1] == bytes([tag]))

    hits = [st for st in states if fits(st)]
    tagged = [st for st in hits if st[1] is not None]
    if len(tagged) == 1:
        st = tagged[0]
    elif not tagged and len(hits) == 1:
        st = hits[0]
    else:
        return None
    rest = data[st[1] is not None:]
    out = []
    for n, (t, w) in st[3]:
        b, rest = rest[:size(t, w)], rest[size(t, w):]
        if t == "bool":
            if b[0] > 1:
                return None
            out.append([n, "true" if b[0] else "false"])
        elif t == "bytes":
            if b[0] > w:
                return None
            v = b[1:1 + b[0]]
            try:
                txt = v.decode()
                ok = not any(unicodedata.category(c) == "Cc" for c in txt)
            except UnicodeDecodeError:
                ok = False
            out.append([n, "text:" + txt if ok else "hex:" + v.hex()])
        else:
            out.append([n, str(int.from_bytes(b, "little")) if t[0] == "u" else b.hex()])
    return {"name": st[0], "fields": out}


def idl_decode_event(events, log: bytes):
    if log[:3] != b"EVT" or len(log) < 11 or log[3:11] not in events:
        return None
    name, fs = events[log[3:11]]
    data = log[11:]
    if len(data) != sum(w for _, (_, w) in fs):
        return None
    out = []
    for n, (t, w) in fs:
        b, data = data[:w], data[w:]
        if t == "bool":
            if b[0] > 1:
                return None
            out.append([n, "true" if b[0] else "false"])
        else:
            out.append([n, str(int.from_bytes(b, "little")) if t[0] == "u" else b.hex()])
    return {"name": name, "fields": out}


def check_idl(f, ck, _):
    ixs, events, states = idl_parse(f["idl"])
    for c in f["types"]:
        text = f["idl"].replace('"type":"bytes(32)"', '"type":"' + c["type"] + '"')
        if c["valid"]:
            kind, n = idl_type(c["type"])
            ck.eq(n + (kind == "bytes"), c["size"], f"types {c['type']} encoded size")
            idl_parse(text)
        else:
            ck.rejects(lambda: idl_parse(text), f"types {c['type']}")
    ck.n += 1
    for c in f["encode"]:
        ck.eq(idl_encode(ixs, c["instruction"], c["args"]).hex(), c["data"], f"encode {c['instruction']} {c['args']}")
    for c in f["invalid"]:
        ck.rejects(lambda: idl_encode(ixs, c["instruction"], c["args"]), f"invalid {c['instruction']} ({c['why']})",
                   IDL_WHY.get(c["why"]))
    for i, c in enumerate(f["events"]):
        ck.eq(idl_decode_event(events, unhex(c["log"])), c["event"], f"events[{i}]")
    for i, c in enumerate(f["accounts"]):
        ck.eq(idl_decode_account(states, unhex(c["data"])), c["account"], f"accounts[{i}]")
    ids = f["ids"]
    ck.eq(H32("bombyx/v1/loader32", b"").hex(), ids["loader"], "loader id")
    for p in ids["program_id"]:
        ck.eq(H32("bombyx/v1/program32", unhex(p["txid"], 48) + le(p["index"], 2)).hex(), p["id"], f"program_id #{p['index']}")
    for i, p in enumerate(ids["program_meta"]):
        ck.eq(H32("bombyx/v1/program-meta32", unhex(p["program"], 32)).hex(), p["id"], f"program_meta[{i}]")
    for c in f["deposits"]["account"]:
        ck.eq(str((400 + c["data_len"]) * 1000), c["atoms"], f"account deposit {c['data_len']}")
    for c in f["deposits"]["deploy"]:
        ck.eq(str((400 + c["code_len"] + 400 + 33) * 1000), c["atoms"], f"deploy deposit {c['code_len']}")
    for i, p in enumerate(ids["pda"]):
        sb = unhex(p["seeds_hex"])
        seeds, at = [], 1
        if not sb or sb[0] > 16:
            raise Fail(f"pda[{i}]: bad seed count")
        for _ in range(sb[0]):
            n = sb[at] if at < len(sb) else 99
            if n > 32 or at + 1 + n > len(sb):
                raise Fail(f"pda[{i}]: bad seeds encoding")
            seeds.append(sb[at + 1:at + 1 + n])
            at += 1 + n
        ck.eq(at, len(sb), f"pda[{i}]: seeds encoding length")
        ck.eq([unhex(s) for s in p["seeds"]], seeds, f"pda[{i}]: seeds match seeds_hex")
        ck.eq(H32("bombyx/v1/pda32", unhex(p["program"], 32) + sb).hex(), p["id"], f"pda[{i}]")


CHECKS = [("address.json", check_address), ("tx.json", check_tx), ("sighash.json", check_sighash),
          ("auth.json", check_auth), ("idl.json", check_idl)]


def main(argv) -> int:
    d = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[2] / "vectors"
    try:
        files = {n: json.loads((d / n).read_text(encoding="utf-8")) for n, _ in CHECKS}
    except (OSError, ValueError) as e:
        print(f"FAIL: cannot load vectors from {d}: {e}", file=sys.stderr)
        return 1
    for n, fn in CHECKS:
        ck = Ck()
        try:
            if files[n].get("format") != FORMAT:
                raise Fail(f"format is not {FORMAT}")
            fn(files[n], ck, files)
        except Fail as e:
            print(f"FAIL {n}: {e}", file=sys.stderr)
            return 1
        except (KeyError, TypeError, ValueError, IndexError) as e:
            print(f"FAIL {n}: malformed vector file ({type(e).__name__}: {e})", file=sys.stderr)
            return 1
        print(f"{n}: {ck.n} checks ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
