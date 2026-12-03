"""Build or verify a file://-compatible snapshot of the evidence explorer."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def render():
    report = json.loads((ROOT / "report.json").read_text(encoding="utf-8"))
    template = (ROOT / "web" / "template.html").read_text(encoding="utf-8")
    token = "__AGGREGATE_REPORT__"
    if template.count(token) != 1:
        raise ValueError("expected one report slot")
    encoded = json.dumps(report, separators=(",", ":"), ensure_ascii=True).replace("<", "\\u003c")
    return template.replace(token, encoded)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    path = ROOT / "index.html"
    encoded = render().encode("utf-8")
    if args.check:
        if not path.is_file() or path.read_bytes() != encoded:
            raise SystemExit("index.html is stale; run python build_view.py")
    else:
        path.write_bytes(encoded)
