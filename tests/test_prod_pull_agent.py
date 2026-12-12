"""Fail-closed behaviour of the prod pull agent against tampered DMZ bundles.

Builds a tiny synthetic OCI archive, signs it with real cosign (the $COSIGN command, offline),
then mutates the staged copy the way an attacker or a broken transfer would.
"""

import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from artifact import PAYLOAD, sha256  # noqa: E402

COSIGN = shlex.split(os.environ.get("COSIGN", "cosign"))
SIGNING_CONFIG = ROOT / "security/sigstore-offline.json"
COMMIT = "a" * 40


def cosign(*args):
    subprocess.run([*COSIGN, *args], cwd=ROOT, check=True, capture_output=True, timeout=120,
                   env={**os.environ, "COSIGN_PASSWORD": ""})


def write_oci_archive(path: Path) -> str:
    manifest = b'{"schemaVersion": 2, "layers": []}'
    digest = hashlib.sha256(manifest).hexdigest()
    index = json.dumps({"schemaVersion": 2, "manifests": [{"digest": f"sha256:{digest}"}]}).encode()
    with tarfile.open(path, "w") as tar:
        for name, data in (("index.json", index), (f"blobs/sha256/{digest}", manifest)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return f"sha256:{digest}"


def write_sums(bundle: Path) -> None:
    (bundle / "SHA256SUMS").write_text("".join(f"{sha256(bundle / n)}  {n}\n" for n in PAYLOAD))


class ProdPullAgentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (ROOT / "build").mkdir(exist_ok=True)
        cls.tmp = Path(tempfile.mkdtemp(prefix="agent-test-", dir=ROOT / "build"))
        for name in ("trusted", "attacker"):
            cosign("generate-key-pair", "--output-key-prefix", str(cls.tmp / name))
        cls.good = cls.make_bundle("good", key="trusted")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    @classmethod
    def make_bundle(cls, name, key, claimed_digest=None):
        bundle = cls.tmp / name
        bundle.mkdir()
        digest = write_oci_archive(bundle / "image.oci.tar")
        (bundle / "sbom.cdx.json").write_text('{"bomFormat": "CycloneDX"}')
        release = {"service": "health-service", "source_commit": COMMIT,
                   "image_digest": claimed_digest or digest}
        (bundle / "release.json").write_text(json.dumps(release))
        write_sums(bundle)
        cosign("sign-blob", "--yes", "--key", str(cls.tmp / f"{key}.key"),
               "--signing-config", str(SIGNING_CONFIG),
               "--bundle", str(bundle / "SHA256SUMS.sigstore.json"), str(bundle / "SHA256SUMS"))
        return bundle

    def staged_copy(self):
        staged = Path(tempfile.mkdtemp(dir=self.tmp)) / "dmz"
        shutil.copytree(self.good, staged)
        return staged

    def run_agent(self, staging):
        gitops = Path(tempfile.mkdtemp(dir=self.tmp))
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/prod_pull_agent.py"), "--staging", str(staging),
             "--trusted-key", str(self.tmp / "trusted.pub"), "--gitops-dir", str(gitops),
             "--workdir", str(self.tmp / "work")],
            capture_output=True, text=True, timeout=180,
        )
        return result, gitops / "release.env"

    def assertRejected(self, staging, reason):
        result, pin = self.run_agent(staging)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(reason, result.stderr)
        self.assertFalse(pin.exists(), "a rejected release must never be pinned")

    def test_release_manifest_records_the_archive_digest(self):
        bundle = self.staged_copy()
        subprocess.run([sys.executable, str(ROOT / "scripts/release_manifest.py"), str(bundle),
                        "--service", "health-service", "--commit", COMMIT],
                       check=True, capture_output=True, timeout=30)
        release = json.loads((bundle / "release.json").read_text())
        self.assertEqual(release["image_digest"], write_oci_archive(self.tmp / "reference.tar"))
        self.assertIn(f"{sha256(bundle / 'release.json')}  release.json", (bundle / "SHA256SUMS").read_text())

    def test_verified_release_is_pinned_by_digest(self):
        result, pin = self.run_agent(self.good)
        self.assertEqual(result.returncode, 0, result.stderr)
        digest = json.loads((self.good / "release.json").read_text())["image_digest"]
        self.assertIn(f"health-service@{digest}", pin.read_text())

    def test_flipped_byte_in_image_is_rejected(self):
        staged = self.staged_copy()
        data = bytearray((staged / "image.oci.tar").read_bytes())
        data[600] ^= 0x01
        (staged / "image.oci.tar").write_bytes(bytes(data))
        self.assertRejected(staged, "checksum mismatch for image.oci.tar")

    def test_regenerated_checksums_break_the_signature(self):
        staged = self.staged_copy()
        (staged / "sbom.cdx.json").write_text('{"bomFormat": "forged"}')
        write_sums(staged)
        self.assertRejected(staged, "signature verification failed")

    def test_missing_signature_is_rejected(self):
        staged = self.staged_copy()
        (staged / "SHA256SUMS.sigstore.json").unlink()
        self.assertRejected(staged, "unexpected bundle layout")

    def test_unexpected_extra_file_is_rejected(self):
        staged = self.staged_copy()
        (staged / "post-install.sh").write_text("#!/bin/sh\n")
        self.assertRejected(staged, "unexpected bundle layout")

    def test_untrusted_signing_key_is_rejected(self):
        self.assertRejected(self.make_bundle("attacker-signed", key="attacker"),
                            "signature verification failed")

    def test_signed_release_with_wrong_image_digest_is_rejected(self):
        self.assertRejected(self.make_bundle("wrong-digest", key="trusted", claimed_digest="sha256:" + "f" * 64),
                            "does not match release.json")


if __name__ == "__main__":
    unittest.main()
