#!/usr/bin/env python3

import json
import re
import sys

from tools_ref import ADDR, TIP, canonical, expand, req


def amount(v):
    if type(v) is int and 0 <= v < 2**64:
        return v
    if isinstance(v, str) and re.fullmatch(r"0|[1-9][0-9]*", v) and int(v) < 2**64:
        return int(v)
    return None


def expand_select(line, fetched):
    v = json.loads(line)
    body = v["body"]
    sel = body.pop("bombyx_select")
    assert "response_format" not in body
    result = fetched[sel["tool"]]["results"][sel["call"]]
    for k in sel["path"]:
        result = result[k]
    sums, picks = sel.get("sum", []), sel.get("pick", [])
    rows = [{k: r[k] for k in sums + picks} for r in result]
    for k in sums:
        assert all(amount(r[k]) is not None for r in rows) and sum(amount(r[k]) for r in rows) < 2**64
    v = json.loads(expand(json.dumps(v, ensure_ascii=False), fetched))
    n = len(rows)
    user = [m for m in v["body"]["messages"] if m["role"] == "user"][-1]
    user["content"] += '\n\n[select: tool %d call %d path %s] Answer {"rows":[...]} with the zero-based positions of the matching entries.' % (
        sel["tool"], sel["call"], canonical(sel["path"]))
    schema = {"type": "object", "additionalProperties": False, "required": ["rows"],
              "properties": {"rows": {"type": "array", "maxItems": n, "items": {"type": "integer", "minimum": 0, "maximum": max(n - 1, 0)}}}}
    v["body"]["response_format"] = {"type": "json_schema", "json_schema": {"name": "bombyx_select", "schema": schema, "strict": True}}
    return canonical(v), {"sum": sums, "pick": picks, "rows": rows}


def tally(stored, content):
    try:
        answer = json.loads(content)
    except ValueError:
        return {"error": True}
    if not isinstance(answer, dict) or set(answer) != {"rows"} or not isinstance(answer["rows"], list):
        return {"error": True}
    idx = answer["rows"]
    if any(type(i) is not int or not 0 <= i < len(stored["rows"]) for i in idx) or len(set(idx)) != len(idx):
        return {"error": True}
    idx = sorted(idx)
    rows = stored["rows"]
    return {"count": len(idx), "rows": idx,
            "sum": {k: sum(amount(rows[i][k]) for i in idx) for k in stored["sum"]},
            "pick": {k: [rows[i][k] for i in idx] for k in stored["pick"]}}


TXS = {"next": "254278:21", "txs": [{"height": 254346, "index": 23, "txid": "e0" * 48}, {"height": 254338, "index": 0, "txid": "64" * 48},
                                    {"height": 254321, "index": 0, "txid": "2e" * 48}, {"height": 254307, "index": 24, "txid": "bf" * 48}]}
UTXOS = [{"amount": "150572491", "coinbase": False, "height": 267756, "index": 3, "spendable": True, "txid": "5d" * 48},
         {"amount": "18446744073558979124", "coinbase": True, "height": 267700, "index": 0, "spendable": False, "txid": "6e" * 48},
         {"amount": "0", "coinbase": False, "height": 267650, "index": 1, "spendable": True, "txid": "7f" * 48}]
ASK = [{"role": "system", "content": "只依据所给数据回答。"}, {"role": "user", "content": "List the transactions at block index 0."}]
CASES = [
    {
        "name": "page rows, integer sum and pick",
        "line": req("s1", ASK, [{"tool": "chain", "calls": [{"method": "getaddresstxs", "params": {"address": ADDR, "limit": 4}}]}],
                    bombyx_select={"tool": 0, "call": 0, "path": ["txs"], "sum": ["index"], "pick": ["height"]}, max_tokens=64),
        "fetched": [{"height": 254374, "tip": TIP, "results": [TXS]}],
        "answers": ['{"rows":[2,1]}', ' {"rows": []}\n', '{"rows":[1,1]}', '{"rows":[4]}', '{"rows":[-1]}', '{"rows":[1.0]}',
                    '```json\n{"rows":[1]}\n```', '{"rows":[1],"count":1}', '[1]'],
    },
    {
        "name": "second tool, top-level array, digit-string amounts",
        "line": req("s2", [{"role": "user", "content": "Which outputs are spendable?"}],
                    [{"tool": "code", "repo": "https://example.org/r", "commit": "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "paths": ["a"]},
                     {"tool": "chain", "calls": [{"method": "getaccount", "params": [ADDR]}, {"method": "getutxos", "params": {"address": ADDR}}]}],
                    bombyx_select={"tool": 1, "call": 1, "path": [], "sum": ["amount", "index"], "pick": ["txid", "spendable"]}),
        "fetched": [{"files": ["x"]}, {"height": 273459, "tip": TIP, "results": [{"balance": "1"}, UTXOS]}],
        "answers": ['{"rows":[2,0,1]}', '{"rows":[0,2]}'],
    },
    {
        "name": "empty array, no fields",
        "line": req("s3", ASK, [{"tool": "chain", "calls": [{"method": "getaddresstxs", "params": {"address": ADDR, "limit": 4}}]}],
                    bombyx_select={"tool": 0, "call": 0, "path": ["txs"]}),
        "fetched": [{"height": 1, "tip": TIP, "results": [{"next": None, "txs": []}]}],
        "answers": ['{"rows":[]}', '{"rows":[0]}'],
    },
]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "chain/crates/bombyx-client/tests/vectors/select.json"
    vec = []
    for c in CASES:
        expanded, stored = expand_select(c["line"], c["fetched"])
        vec.append(dict(c, expanded=expanded, stored=stored, answers=[{"content": a, "result": tally(stored, a)} for a in c["answers"]]))
    with open(out, "w", encoding="utf-8") as f:
        json.dump(vec, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print("wrote %d cases to %s" % (len(vec), out))


if __name__ == "__main__":
    main()
