from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.control_contract import load_control_contract, validate_control_contract_document


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a DPN Operational Control contract.")
    parser.add_argument("path", nargs="?", default=".dpn/operational-control.json")
    args = parser.parse_args()
    path = Path(args.path)

    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"ERROR: contract not found: {path}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"ERROR: invalid JSON in {path}: {exc}", file=sys.stderr)
        return 2

    errors = validate_control_contract_document(document)
    if errors:
        print(f"DPN control contract INVALID: {path}", file=sys.stderr)
        for error in errors:
            print(f" - {error}", file=sys.stderr)
        return 1

    contract = load_control_contract(path)
    print(
        f"DPN control contract OK: {contract.product_id} "
        f"({contract.repository.full_name}, tier {contract.security.tier})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
