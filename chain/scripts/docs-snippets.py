#!/usr/bin/env python3
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CODE = ROOT / "docs/en/developers/code"
PAGES = ["developers/types.md", "developers/ctx.md", "developers/accounts.md", "developers/encoding.md", "developers/fees.md", "tutorials/00-counter.md"]


def lines(text):
    return [l.strip() for l in text.splitlines() if l.strip() and l.strip() != "…"]


def main():
    crates = {
        c.name: "\n".join(lines("\n".join(p.read_text() for p in sorted(c.rglob("*.rs")) if "target" not in p.parts)))
        for c in sorted(CODE.iterdir())
        if (c / "Cargo.toml").exists()
    }
    failed = 0
    for page in [ROOT / "docs/en" / p for p in PAGES] + [ROOT / "docs" / p for p in PAGES]:
        blocks = re.findall(r"^```rust\n(.*?)^```$", page.read_text(), re.S | re.M)
        for block in blocks:
            snippet = "\n".join(lines(block))
            if not any(snippet in source for source in crates.values()):
                failed += 1
                print(f"{page.relative_to(ROOT)}: snippet not in {', '.join(crates)}:\n{block}", file=sys.stderr)
        print(f"{page.relative_to(ROOT)}: {len(blocks)} snippets")
    if failed:
        sys.exit(1)
    print("DOCS-SNIPPETS PASS")


if __name__ == "__main__":
    main()
