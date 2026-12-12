#!/usr/bin/env python3
"""Prod zone pull agent: fetch a release from DMZ staging, verify it, then promote it via GitOps.

Runs inside the isolated deployment domain and only makes outbound pulls, so the CI runner
never needs inbound SSH/WinRM access. Every check fails closed: nothing is promoted unless
the signature, every checksum, the image digest, the service binding and the release order
all check out.
"""

import argparse
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from artifact import PAYLOAD, SIGNATURE, SUMS, oci_manifest_digest, sha256

EXPECTED_FILES = {*PAYLOAD, SUMS, SIGNATURE}
MAX_FILE_BYTES = 4 << 30
RELEASE_SCHEMA = {
    "service": re.compile(r"[a-z0-9][a-z0-9-]{0,62}", re.ASCII),
    "source_commit": re.compile(r"[0-9a-f]{40}", re.ASCII),
    "image_digest": re.compile(r"sha256:[0-9a-f]{64}", re.ASCII),
}


class RejectedRelease(Exception):
    pass


def copy_regular_file(source: Path, target: Path) -> None:
    # No symlinks, devices or FIFOs from the DMZ, and a hard size cap.
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as src, target.open("wb") as dst:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise RejectedRelease(f"{source.name} is not a regular file")
        copied = 0
        while chunk := src.read(1 << 20):
            copied += len(chunk)
            if copied > MAX_FILE_BYTES:
                raise RejectedRelease(f"{source.name} exceeds {MAX_FILE_BYTES} bytes")
            dst.write(chunk)


def pull(staging: Path, local: Path) -> Path:
    # Verify and use a private copy: the DMZ can change between our check and our use.
    present = {p.name for p in staging.iterdir()}
    if present != EXPECTED_FILES:
        raise RejectedRelease(f"unexpected bundle layout: missing {sorted(EXPECTED_FILES - present)}, "
                              f"extra {sorted(present - EXPECTED_FILES)}")
    for name in EXPECTED_FILES:
        copy_regular_file(staging / name, local / name)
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


def verify_release(bundle: Path, service: str) -> dict:
    release = json.loads((bundle / "release.json").read_text())
    for field, pattern in RELEASE_SCHEMA.items():
        if not isinstance(release.get(field), str) or not pattern.fullmatch(release[field]):
            raise RejectedRelease(f"release.json field '{field}' is missing or malformed")
    if type(release.get("source_time")) is not int:
        raise RejectedRelease("release.json field 'source_time' must be an integer")
    # One signing key may serve many services: a valid signature alone does not bind the target.
    if release["service"] != service:
        raise RejectedRelease(f"bundle is for '{release['service']}', this agent deploys '{service}'")
    try:
        actual = oci_manifest_digest(bundle / "image.oci.tar")
    except (KeyError, ValueError) as exc:
        raise RejectedRelease(f"image archive is malformed: {exc}") from exc
    if actual != release["image_digest"]:
        raise RejectedRelease(f"image digest {actual} does not match release.json")
    return release


def current_release(pin: Path) -> dict:
    if not pin.exists():
        return {}
    return dict(line.split("=", 1) for line in pin.read_text().splitlines() if "=" in line)


def check_order(release: dict, running: dict) -> bool:
    """Return False when this exact release is already pinned; reject replays of older ones."""
    running_time = int(running.get("source_time", "-1"))
    if release["source_time"] < running_time:
        raise RejectedRelease("bundle is older than the running release; roll back with a reviewed GitOps revert")
    if release["source_time"] == running_time:
        if not running.get("image", "").endswith(f"@{release['image_digest']}"):
            raise RejectedRelease("a different image is already pinned for this source revision")
        return False
    return True


def promote(bundle: Path, release: dict, registry: str, pin: Path) -> None:
    image = f"{registry}/{release['service']}@{release['image_digest']}"
    print(f"MOCK import: skopeo copy oci-archive:{bundle / 'image.oci.tar'} docker://{image}")
    pin.write_text(f"image={image}\nsource_commit={release['source_commit']}\n"
                   f"source_time={release['source_time']}\n")
    print(f"pinned {image} in {pin}")
    print("MOCK promote: signed commit (git commit -S) and push to the prod GitOps repo; "
          "Argo CD checks the commit signature and reconciles")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--staging", type=Path, required=True, help="DMZ staging location")
    parser.add_argument("--trusted-key", type=Path, required=True, help="prod-zone trust anchor")
    parser.add_argument("--gitops-dir", type=Path, required=True)
    parser.add_argument("--service", default="health-service")
    parser.add_argument("--registry", default="registry.prod.internal/banking")
    parser.add_argument("--workdir", type=Path, default=Path(tempfile.gettempdir()))
    args = parser.parse_args()

    pin = args.gitops_dir / "release.env"
    args.workdir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="release-", dir=args.workdir) as tmp:
        try:
            bundle = pull(args.staging, Path(tmp))
            verify_signature(bundle, args.trusted_key)
            verify_checksums(bundle)
            release = verify_release(bundle, args.service)
            is_new = check_order(release, current_release(pin))
        except (RejectedRelease, OSError, ValueError, KeyError) as exc:
            print(f"REJECTED: {exc}", file=sys.stderr)
            return 1
        print(f"verified {release['service']}@{release['image_digest']} (commit {release['source_commit'][:12]})")
        if is_new:
            promote(bundle, release, args.registry, pin)
        else:
            print("already pinned; nothing to promote")
    return 0


if __name__ == "__main__":
    sys.exit(main())
