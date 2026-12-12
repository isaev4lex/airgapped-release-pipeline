#!/usr/bin/env python3
"""Fail closed when the mirrored vulnerability database is missing or stale.

A scan against an old feed passes builds that a fresh feed would block, so staleness is a
policy failure, not a warning. A committed break-glass record (dual-approved through
CODEOWNERS, valid for at most 24h) extends the window for one named incident.
"""

import argparse
import datetime as dt
import json
import sys
import tomllib
from pathlib import Path

MAX_AGE = dt.timedelta(hours=24)
BREAK_GLASS_MAX_AGE = dt.timedelta(hours=72)
BREAK_GLASS_MAX_VALIDITY = dt.timedelta(hours=24)
CLOCK_SKEW = dt.timedelta(minutes=5)


def break_glass_ticket(path: Path, now: dt.datetime) -> str | None:
    if not path.exists():
        return None
    record = tomllib.loads(path.read_text())
    approvers = {a.strip().lower() for a in record.get("approved_by", []) if isinstance(a, str) and a.strip()}
    approved, expires = record.get("approved_at"), record.get("expires_at")
    if not (isinstance(record.get("ticket"), str) and record["ticket"].strip() and len(approvers) >= 2
            and all(isinstance(t, dt.datetime) and t.tzinfo for t in (approved, expires))):
        raise ValueError(f"{path}: needs a ticket, two distinct approvers and zoned approved_at/expires_at")
    if not approved <= now < expires or expires - approved > BREAK_GLASS_MAX_VALIDITY:
        raise ValueError(f"{path}: break-glass is expired, future-dated or valid for more than 24h")
    return record["ticket"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--metadata", type=Path, default=Path(".cache/trivy/db/metadata.json"))
    parser.add_argument("--break-glass", type=Path, default=Path("security/break-glass.toml"))
    parser.add_argument("--now", type=dt.datetime.fromisoformat, default=dt.datetime.now(dt.UTC))
    args = parser.parse_args()

    try:
        ticket = break_glass_ticket(args.break_glass, args.now)
        updated = dt.datetime.fromisoformat(json.loads(args.metadata.read_text())["UpdatedAt"])
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    age = args.now - updated
    limit = BREAK_GLASS_MAX_AGE if ticket else MAX_AGE
    hours = age.total_seconds() / 3600
    if age < -CLOCK_SKEW:
        print(f"FAIL: vulnerability DB timestamp {updated} is in the future", file=sys.stderr)
        return 1
    if age > limit:
        print(f"FAIL: vulnerability DB is {hours:.1f}h old (limit {limit.total_seconds() / 3600:.0f}h)",
              file=sys.stderr)
        return 1
    if ticket and age > MAX_AGE:
        print(f"BREAK-GLASS {ticket}: scanning with a {hours:.1f}h old DB; "
              "a rescan is mandatory once the mirror recovers")
    print(f"OK: vulnerability DB updated {updated:%Y-%m-%d %H:%M} UTC ({hours:.1f}h ago)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
