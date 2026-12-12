"""Content-addressing helpers shared by the build-zone packager and the prod-zone agent."""

import hashlib
import json
import tarfile
from pathlib import Path

PAYLOAD = ("image.oci.tar", "sbom.cdx.json", "release.json")
SUMS = "SHA256SUMS"
SIGNATURE = "SHA256SUMS.sigstore.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def oci_manifest_digest(archive: Path) -> str:
    """Return the single image manifest digest, after proving the manifest blob matches it."""
    with tarfile.open(archive) as tar:
        manifests = json.load(tar.extractfile("index.json"))["manifests"]
        if len(manifests) != 1:
            raise ValueError(f"expected one image manifest in {archive.name}, found {len(manifests)}")
        algorithm, hex_digest = manifests[0]["digest"].split(":", 1)
        if algorithm != "sha256":
            raise ValueError(f"unsupported digest algorithm {algorithm}")
        blob = tar.extractfile(f"blobs/sha256/{hex_digest}").read()
    if hashlib.sha256(blob).hexdigest() != hex_digest:
        raise ValueError("image manifest blob does not match its digest")
    return f"sha256:{hex_digest}"
