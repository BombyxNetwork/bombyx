#!/usr/bin/env python3

import argparse
import sys
import time

from openai import OpenAI


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--api-key", required=True)
    ap.add_argument("--input", required=True)
    ap.add_argument("--timeout", type=float, default=120.0)
    a = ap.parse_args()

    client = OpenAI(base_url=a.base_url, api_key=a.api_key)
    models = client.models.list()
    print("models", [m.id for m in models.data], file=sys.stderr)

    with open(a.input, "rb") as f:
        up = client.files.create(file=f, purpose="batch")
    print("file", up.id, up.bytes, file=sys.stderr)

    batch = client.batches.create(input_file_id=up.id, endpoint="/v1/chat/completions", completion_window="24h")
    print("batch", batch.id, batch.status, file=sys.stderr)

    deadline = time.monotonic() + a.timeout
    while batch.status not in ("completed", "failed", "cancelled", "expired"):
        if time.monotonic() > deadline:
            print("timeout", batch.status, file=sys.stderr)
            return 1
        time.sleep(0.5)
        batch = client.batches.retrieve(batch.id)
    print("status", batch.status, batch.request_counts, file=sys.stderr)
    if batch.status != "completed" or batch.output_file_id is None:
        print("errors", batch.errors, file=sys.stderr)
        return 1

    listed = [b.id for b in client.batches.list(limit=10).data]
    if batch.id not in listed:
        print("batch missing from list", listed, file=sys.stderr)
        return 1

    content = client.files.content(batch.output_file_id)
    sys.stdout.write(content.text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
