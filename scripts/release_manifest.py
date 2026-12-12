#!/usr/bin/env python3
"""Build zone: describe a release and checksum every payload file for one-way staging."""

import argparse
import json
import sys
from pathlib import Path

from artifact import PAYLOAD, SUMS, oci_manifest_digest, sha256


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release_dir", type=Path)
    parser.add_argument("--service", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--source-time", type=int, required=True, help="commit time, orders releases")
    args = parser.parse_args()

    digest = oci_manifest_digest(args.release_dir / "image.oci.tar")
    release = {"service": args.service, "source_commit": args.commit,
               "source_time": args.source_time, "image_digest": digest}
    (args.release_dir / "release.json").write_text(json.dumps(release, indent=2) + "\n")

    sums = "".join(f"{sha256(args.release_dir / name)}  {name}\n" for name in PAYLOAD)
    (args.release_dir / SUMS).write_text(sums)
    print(f"release {args.service}@{digest} from commit {args.commit[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
