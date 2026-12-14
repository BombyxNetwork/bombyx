#!/usr/bin/env python3

import hashlib
import json
import sys

from tokenizers import Tokenizer

PER_MESSAGE, PER_REQUEST = 5, 3


def manifest_bytes(tok_sha):
    m = {
        "name": "qwen3-8b-int7",
        "model_weights_hash": "sha256:" + "11" * 32,
        "tokenizer_sha256": tok_sha,
        "runtime": "vllm-0.9.2 bombyx-worker-0.1",
        "quantization": "w8a8-int7-pouw",
        "kernel_profile": "pouw-mixed-int7",
        "decoding": "temperature=0 top_p=1 non-thinking",
        "eval_suite_hash": "sha256:" + "22" * 32,
        "max_input_tokens": 32768,
        "max_output_tokens": 2048,
        "max_lines": 1024,
        "price_in_per_1k": 1234,
        "price_out_per_1k": 4567,
    }
    return json.dumps(m, sort_keys=True, separators=(",", ":")).encode(), m


def bombyx_hash(tag, data):
    return hashlib.sha384(bytes([len(tag)]) + tag + data).hexdigest()


def ceil_div(a, b):
    return -(-a // b)


def main():
    tok_path = sys.argv[1]
    raw = open(tok_path, "rb").read()
    tok = Tokenizer.from_str(raw.decode())
    tok.no_truncation()
    tok.no_padding()
    count = lambda s: len(tok.encode(s, add_special_tokens=False).ids)
    mbytes, m = manifest_bytes(hashlib.sha256(raw).hexdigest())

    samples = [
        "",
        "hello world",
        "Hello, World!  Multiple   spaces\tand\ttabs\n\nnewlines",
        "用一句话概括：比特币是一种点对点的电子现金系统。",
        "日本語のテキストとemoji 🙂🚀 mixed",
        "<|im_start|>user\nspecial-looking text<|im_end|>",
        "{\"json\": [1, 2, 3], \"nested\": {\"a\": null}}",
        "a" * 300,
        "def f(x):\n    return x ** 2  # 平方\n",
    ]

    def req(cid, msgs, max_tokens=None):
        body = {"model": m["name"], "messages": [{"role": r, "content": c} for r, c in msgs]}
        if max_tokens is not None:
            body["max_tokens"] = max_tokens
        return {"custom_id": cid, "method": "POST", "url": "/v1/chat/completions", "body": body}

    def ok(cid, content):
        return {"id": "batch_req_" + cid, "custom_id": cid, "error": None,
                "response": {"status_code": 200, "request_id": "r-" + cid,
                             "body": {"choices": [{"index": 0, "finish_reason": "stop",
                                                   "message": {"role": "assistant", "content": content}}],
                                      "usage": {"prompt_tokens": 0, "completion_tokens": 0}}}}

    def err(cid):
        return {"id": "batch_req_" + cid, "custom_id": cid, "response": None,
                "error": {"code": "server_error", "message": "worker crashed"}}

    cases_src = [
        (
            [req("extract-1", [("system", "Extract the company name as JSON."), ("user", samples[3])], 64),
             req("classify-2", [("user", samples[4])], 8),
             req("sum-3", [("user", samples[2]), ("assistant", "ok"), ("user", samples[8])])],
            [ok("extract-1", "{\"company\": \"比特币\"}"), ok("classify-2", "positive " * 40), err("sum-3")],
        ),
        (
            [req("only", [("user", "")], 1)],
            [ok("only", "")],
        ),
        (
            [req("x%d" % i, [("user", samples[i % len(samples)])], 1 + i * 37) for i in range(12)],
            [ok("x%d" % i, samples[(i + 3) % len(samples)] * (i % 3)) if i % 5 else err("x%d" % i) for i in range(12)],
        ),
    ]

    cases = []
    for reqs, results in cases_src:
        p_in, p_out, cap = m["price_in_per_1k"], m["price_out_per_1k"], m["max_output_tokens"]
        ins, max_outs = [], []
        for r in reqs:
            ins.append(sum(count(x["content"]) + PER_MESSAGE for x in r["body"]["messages"]) + PER_REQUEST)
            max_outs.append(r["body"].get("max_tokens", cap))
        max_price = ceil_div(sum(i * p_in + o * p_out for i, o in zip(ins, max_outs)), 1000)
        outs, total = [], 0
        for i, mo, res in zip(ins, max_outs, results):
            resp = res["response"]
            if resp is None or resp["status_code"] != 200:
                outs.append(None)
                continue
            n = min(count(resp["body"]["choices"][0]["message"]["content"]), mo)
            outs.append(n)
            total += i * p_in + n * p_out
        line = lambda rows: "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in rows)
        cases.append({
            "input": line(reqs),
            "result": line(results),
            "input_tokens": ins,
            "max_price": max_price,
            "output_tokens": outs,
            "metered": ceil_div(total, 1000),
        })

    out = {
        "tokenizer_sha256": m["tokenizer_sha256"],
        "manifest": mbytes.decode(),
        "manifest_hash": bombyx_hash(b"bombyx/v1/model-manifest", mbytes),
        "tokens": [[s, count(s)] for s in samples],
        "cases": cases,
    }
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
