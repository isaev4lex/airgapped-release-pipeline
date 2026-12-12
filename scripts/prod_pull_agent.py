#!/usr/bin/env python3
"""Prod zone pull agent: fetch a release from DMZ staging, verify it, then promote it via GitOps.

Runs inside the isolated deployment domain and only makes outbound pulls, so the CI runner
never needs inbound SSH/WinRM access. Every check fails closed: nothing is promoted unless
the signature, every checksum and the image digest all match.
"""

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from artifact import PAYLOAD, SIGNATURE, SUMS, oci_manifest_digest, sha256

EXPECTED_FILES = {*PAYLOAD, SUMS, SIGNATURE}


class RejectedRelease(Exception):
    pass


def pull(staging: Path, local: Path) -> Path:
    # Verify a private copy: the DMZ can change between our check and our use.
    present = {p.name for p in staging.iterdir()}
    if present != EXPECTED_FILES:
        raise RejectedRelease(f"unexpected bundle layout: missing {sorted(EXPECTED_FILES - present)}, "
                              f"extra {sorted(present - EXPECTED_FILES)}")
    for name in EXPECTED_FILES:
        shutil.copyfile(staging / name, local / name)
    return local


def verify_signature(bundle: Path, trusted_key: Path) -> None:
    cosign = shlex.split(os.environ.get("COSIGN", "cosign"))
    # No public transparency log is reachable from this zone; trust is the pinned key.
    result = subprocess.run(
        [*cosign, "verify-blob", "--key", str(trusted_key), "--bundle", str(bundle / SIGNATURE),
         "--insecure-ignore-tlog", str(bundle / SUMS)],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        raise RejectedRelease(f"signature verification failed: {result.stderr.strip()}")


def verify_checksums(bundle: Path) -> None:
    listed = {}
    for line in (bundle / SUMS).read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        listed[name] = digest
    if set(listed) != set(PAYLOAD):
        raise RejectedRelease(f"{SUMS} must list exactly {sorted(PAYLOAD)}")
    for name, digest in listed.items():
        if sha256(bundle / name) != digest:
            raise RejectedRelease(f"checksum mismatch for {name}")


def verify_image(bundle: Path) -> dict:
    release = json.loads((bundle / "release.json").read_text())
    try:
        actual = oci_manifest_digest(bundle / "image.oci.tar")
    except (KeyError, ValueError) as exc:
        raise RejectedRelease(f"image archive is malformed: {exc}") from exc
    if actual != release["image_digest"]:
        raise RejectedRelease(f"image digest {actual} does not match release.json")
    return release


def promote(release: dict, registry: str, gitops_dir: Path) -> None:
    image = f"{registry}/{release['service']}@{release['image_digest']}"
    print(f"MOCK import: skopeo copy oci-archive:image.oci.tar docker://{image}")
    (gitops_dir / "release.env").write_text(f"image={image}\nsource_commit={release['source_commit']}\n")
    print(f"pinned {image} in {gitops_dir / 'release.env'}")
    print("MOCK promote: signed commit (git commit -S) and push to the prod GitOps repo; "
          "Argo CD checks the commit signature and reconciles")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--staging", type=Path, required=True, help="DMZ staging location")
    parser.add_argument("--trusted-key", type=Path, required=True, help="prod-zone trust anchor")
    parser.add_argument("--gitops-dir", type=Path, required=True)
    parser.add_argument("--registry", default="registry.prod.internal/banking")
    parser.add_argument("--workdir", type=Path, default=Path(tempfile.gettempdir()))
    args = parser.parse_args()

    args.workdir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="release-", dir=args.workdir) as tmp:
        try:
            bundle = pull(args.staging, Path(tmp))
            verify_signature(bundle, args.trusted_key)
            verify_checksums(bundle)
            release = verify_image(bundle)
        except (RejectedRelease, OSError, ValueError, KeyError) as exc:
            print(f"REJECTED: {exc}", file=sys.stderr)
            return 1
    print(f"verified {release['service']}@{release['image_digest']} (commit {release['source_commit'][:12]})")
    promote(release, args.registry, args.gitops_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
