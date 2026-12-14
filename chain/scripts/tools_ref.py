#!/usr/bin/env python3

import json
import sys


def canonical(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        raise ValueError("non-integer number")
    if isinstance(v, str):
        out = ['"']
        short = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
        for c in v:
            if c in short:
                out.append(short[c])
            elif ord(c) < 0x20:
                out.append("\\u%04x" % ord(c))
            else:
                out.append(c)
        out.append('"')
        return "".join(out)
    if isinstance(v, list):
        return "[" + ",".join(canonical(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-8"))
        return "{" + ",".join(canonical(k) + ":" + canonical(v[k]) for k in keys) + "}"
    raise TypeError(type(v))


def render(tool, got):
    if tool["tool"] == "chain":
        calls = [{"method": c["method"], "params": c["params"], "result": r} for c, r in zip(tool["calls"], got["results"])]
        assert len(calls) == len(tool["calls"]) == len(got["results"])
        return "[tool: chain @ height %d block %s]\n%s" % (got["height"], got["tip"], canonical({"calls": calls}))
    if "diff_from" in tool:
        return "[tool: code @ %s %s..%s]\n%s" % (tool["repo"], tool["diff_from"], tool["commit"], canonical({"diff": got["diff"]}))
    assert len(got["files"]) == len(tool["paths"])
    files = [{"path": p, "content": c} for p, c in zip(tool["paths"], got["files"])]
    return "[tool: code @ %s %s]\n%s" % (tool["repo"], tool["commit"], canonical({"files": files}))


def expand(line, fetched):
    v = json.loads(line)
    body = v["body"]
    tools = body.pop("bombyx_tools")
    user = [m for m in body["messages"] if m.get("role") == "user"][-1]
    text = user["content"]
    for t, got in zip(tools, fetched, strict=True):
        text += "\n\n" + render(t, got)
    user["content"] = text
    return canonical(v)


TIP = "9f" * 48
C1 = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
C2 = "3f2a" * 10
ADDR = "365ddf73a47fa7a8d23451032049f9e269442194a03996af66cd6dacba1301fd4aa6a5a14a1631d51a875c8525a9e2d3"


def req(cid, messages, tools, **extra):
    body = {"model": "qwen3-1.7b", "messages": messages, "bombyx_tools": tools, **extra}
    return json.dumps({"url": "/v1/chat/completions", "custom_id": cid, "method": "POST", "body": body}, ensure_ascii=False)


CASES = [
    {
        "name": "chain query, pinned tip",
        "line": req("q1", [{"role": "system", "content": "只依据钉住的数据作答。"}, {"role": "user", "content": "解释这个地址的余额。"}],
                    [{"tool": "chain", "calls": [{"method": "getutxos", "params": {"address": ADDR}},
                                                 {"method": "getaddresstxs", "params": {"address": ADDR, "limit": 2}}]}],
                    max_tokens=256),
        "fetched": [{"height": 273459, "tip": TIP, "results": [
            [{"amount": "150572491", "coinbase": False, "height": 267756, "index": 3, "spendable": True, "txid": "5d" * 48}],
            {"next": "273352:45", "txs": [{"height": 273352, "index": 45, "txid": "3c" * 48}, {"height": 270001, "index": 0, "txid": "aa" * 48}]},
        ]}],
    },
    {
        "name": "code files plus diff, escapes and non-ASCII",
        "line": req("c1", [{"role": "user", "content": "first"}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": "说明接口变化"}],
                    [{"tool": "code", "repo": "https://github.com/example/repo.git", "commit": C2, "paths": ["src/lib.rs", "README.md"]},
                     {"tool": "code", "repo": "https://github.com/example/repo.git", "commit": C2, "diff_from": C1, "paths": ["src/lib.rs"]}]),
        "fetched": [
            {"files": ["pub fn f(x: u8) -> \"q\"\t{}\n\u0001\b\f\u001f\u0020\u007f é\\", "# 标题\r\n"]},
            {"diff": "diff --git a/src/lib.rs b/src/lib.rs\nindex 0000..1111 100644\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n"},
        ],
    },
    {
        "name": "mixed chain and code, unicode keys sorted by bytes",
        "line": req("m1", [{"role": "user", "content": ""}],
                    [{"tool": "chain", "calls": [{"method": "getblockheader", "params": ["ab" * 48]}]},
                     {"tool": "code", "repo": "https://example.org/r", "commit": C1, "paths": ["a b/c.txt"]}],
                    temperature=0, seed=7),
        "fetched": [
            {"height": 0, "tip": TIP, "results": [{"é": 1, "z": -3, "A": None, "b": [True, False]}]},
            {"files": [""]},
        ],
    },
]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "chain/crates/bombyx-client/tests/vectors/tools.json"
    vec = [dict(c, expanded=expand(c["line"], c["fetched"])) for c in CASES]
    with open(out, "w", encoding="utf-8") as f:
        json.dump(vec, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print("wrote %d cases to %s" % (len(vec), out))


if __name__ == "__main__":
    main()
