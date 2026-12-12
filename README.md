# Air-gapped release pipeline

A hardened CI/CD pipeline for an internal banking service, built for two constraints: the CI runners have **no outbound internet**, and the production domain **accepts no inbound connections** from CI. Every gate is executable and runs locally with one command; the few mocked steps are labelled as such.

```bash
make mirror   # once, "mirror zone": fetch the vulnerability DB (the only step that downloads scan data)
make verify   # everything else: tests, IaC scan, SCA gate, build, sign, stage, verify, promote, prove
```

Requires Docker with buildx, GNU make, Python 3.11+ and git. Every tool (Trivy, Checkov, cosign, kubectl) is a digest-pinned container started with `--network none`, so the air gap is enforced on every run, not assumed.

## Architecture

```mermaid
flowchart LR
  subgraph M["Mirror zone"]
    DB[("Trivy DB mirror")]
  end
  subgraph B["Build zone: CI runner, no egress"]
    direction TB
    G1["IaC + config scan<br/>Checkov"] --> G2["Feed freshness<br/>+ exception register"]
    G2 --> G3["SCA gate<br/>lockfile + image"]
    G3 --> S["SBOM, SHA256SUMS,<br/>cosign signature"]
  end
  subgraph D["DMZ staging"]
    BUNDLE[["signed bundle<br/>image, SBOM, manifest"]]
  end
  subgraph P["Prod zone: no inbound access"]
    direction TB
    AG["Pull agent<br/>verify signature, checksums, digest"] --> GIT["GitOps repo<br/>release.env pins digest"]
    GIT --> ARGO["Argo CD"] --> K8S["Hardened workload"]
  end
  DB -. "read-only mount" .-> G2
  S -- "one-way publish" --> BUNDLE
  BUNDLE -- "pulled by prod (outbound only)" --> AG
```

Nothing crosses a zone boundary against the firewall: the build zone only writes to the DMZ, and the prod zone only reads from it. The prod zone verifies against [`security/cosign.pub`](security/cosign.pub), a code-owned key the build job cannot replace; the matching private key exists only as a protected CI secret (a KMS or HSM key in the bank), and nothing shipped inside the bundle is trusted.

## Assignment mapping

| Part | Where | How it is verified |
|---|---|---|
| 1. App stub | [`app/app.py`](app/app.py): 39 lines, `/healthz` runs `SELECT 1` (200 or 503), `/livez` never touches the DB | 4 unit tests in the image's `test` stage |
| 1. Known CVE | `waitress==3.0.0` in the hash-locked [`requirements.txt`](app/requirements.txt): CVE-2024-49768, **Critical** | the gate blocks it (`make prove`, step 1) |
| 1. Offline SCA | Trivy with `--offline-scan --skip-db-update`, DB mounted read-only, container without network | `make sca`, plus image scan in `make build` |
| 1. Policy gate + exceptions | [`security/cve-exceptions.toml`](security/cve-exceptions.toml), validated by [`cve_exceptions.py`](scripts/cve_exceptions.py) into a Trivy ignore file; [`CODEOWNERS`](.github/CODEOWNERS) | 12 register tests, 7 feed-freshness tests; `make prove` |
| 2. IaC + hardening | [`deploy/k8s`](deploy/k8s): Kustomize base, prod overlay, OpenShift overlay | `kubectl kustomize` renders both overlays |
| 2. IaC scan | Checkov on rendered manifests, Dockerfile, workflow and secrets, before any build | 0 failed checks, 1 justified skip |
| 3. Cross-domain delivery | [`release_manifest.py`](scripts/release_manifest.py), [`prod_pull_agent.py`](scripts/prod_pull_agent.py), [`deploy/argocd`](deploy/argocd/application.yaml) | 12 release-integrity tests with real cosign against tampered, foreign and replayed bundles |
| 4. Trade-offs | [`DECISIONS.md`](DECISIONS.md) | |

CI runs the same Makefile targets, one job per zone: [`.github/workflows/release-pipeline.yml`](.github/workflows/release-pipeline.yml).

## Gates, in order

| Gate | Fails the pipeline when | Command |
|---|---|---|
| IaC scan | any Checkov check fails on rendered K8s/OpenShift manifests, the Dockerfile or the workflow, or a secret is committed | `make iac` |
| Unit tests | policy, agent or app behaviour regresses | `make test` |
| Feed freshness | the mirrored DB is missing, older than 24h, or dated in the future | `make sca` |
| Exception register | an entry is expired, self-approved, longer than 30 days, wildcarded or missing a field | `make sca` |
| SCA, lockfile | any Critical vulnerability not covered by a valid exception | `make sca` |
| SCA, image | same, across OS packages and the installed Python packages | `make build` |
| Prod agent | the bundle layout, signature, a checksum, the image digest, the target service or the commit format does not match, or the bundle is older than the running release | `make deploy` |

`make prove` demonstrates the negative paths against the real database: with no exception the gate blocks CVE-2024-49768, an expired exception is rejected, and a 48-hour stale feed fails closed. Each check must fail for its expected reason, so a crash or a missing database never counts as a pass.

## Emergency exceptions

An exception is either fully governed or it does not exist. Each entry suppresses **one advisory in one exact package version** (a purl such as `pkg:pypi/waitress@3.0.0`) and carries a ticket, a reason, compensating controls, a requester, a different approver, and an expiry no more than 30 days after approval. The validator turns valid entries into a Trivy ignore file with `expired_at` set, so expiry is enforced twice. When an exception lapses the build fails again on its own. Changes to `security/` require a code-owner review, so a developer cannot approve their own exception.

The register is TOML because Python's standard library parses it: the governance code runs on an air-gapped runner with no package index and no third-party parser in the trust path.

## Cross-domain delivery

1. **Build zone.** BuildKit produces a reproducible OCI archive (`SOURCE_DATE_EPOCH` from the commit time, `rewrite-timestamp`, hash-based `.pyc`): two clean builds of the same commit yield the same image digest, so anyone can rebuild and confirm what was signed. Trivy gates the image and writes a CycloneDX SBOM. `release.json` records the manifest digest read from the archive itself, and `SHA256SUMS` covers every payload file.
2. **Signing.** One cosign signature over `SHA256SUMS` covers the whole bundle. cosign v3 uploads to the public Rekor log by default even with a local key; [`security/sigstore-offline.json`](security/sigstore-offline.json) is an empty signing config that keeps signing fully offline. Local runs use a throwaway key pair, CI uses the protected secret, and in the bank the key is a KMS or HSM reference (`COSIGN_KEY=hashivault://...`).
3. **DMZ.** The bundle is published one way (an artifact upload in CI, a directory locally).
4. **Prod zone.** The agent copies the bundle into a private directory first (regular files only, size-capped, because the DMZ could change between check and use), then requires the exact file set, a valid signature from the pinned key, matching checksums, and an image digest that matches the content-addressed manifest inside the archive. A valid signature is not enough on its own: the bundle must name the service this agent deploys, come from a clean 40-character commit, and be newer than the running release, so a signed bundle for another service or a replayed old one is refused. Rollbacks are a reviewed revert in the GitOps repo, not a replayed bundle. Only then does the agent write `release.env`, the single file it owns in the GitOps repo; Kustomize replacements put that digest into the Deployment, and Argo CD, restricted to agent-signed commits, reconciles it.

Mocked, as allowed by the assignment: the import into the prod registry (`skopeo copy`) and the signed `git push` are printed instead of executed.

## Hardening

- **Image:** Chainguard Python base pinned by digest. Debian 12 distroless carried 2 Critical and 118 High findings on the same scan; Chainguard had none, so the gate only reports what this service adds. Hash-locked wheels, no pip in the runtime image, UID 65532, no shell.
- **Pod:** PSA `restricted` namespace, non-root, read-only root filesystem, `allowPrivilegeEscalation: false`, all capabilities dropped, `seccompProfile: RuntimeDefault`, no service account token, no service links, CPU/memory/ephemeral-storage requests and limits, memory-backed `/tmp`.
- **Network:** default deny in both directions, then three explicit flows: ingress controller to 8080, DNS, and the database subnet on 5432.
- **Secrets:** the DB password and CA come from a mounted Secret provisioned by the platform secret store, never from env or the repo. `PGSSLMODE=verify-full`. The password is re-read on every check, so rotation needs no restart.
- **Availability:** liveness does not depend on the database (a DB outage must not restart every pod), readiness does. Two replicas, zero-unavailable rollouts, a PodDisruptionBudget, spread across nodes.
- **OpenShift:** the overlay drops the fixed UID because `restricted-v2` assigns one from the namespace range, and retargets the router and DNS (port 5353) policies.
- **Supply chain:** every image (including the BuildKit builder in CI), base image and GitHub Action is pinned by digest or commit SHA. The workflow runs with `contents: read` and checks out without persisted credentials.

## Layout

```
app/                     service, unit tests, Dockerfile, hash-locked requirements
security/                exception register, release public key, offline signing config
scripts/                 exception validator, feed freshness, release manifest, prod pull agent
deploy/k8s/              base manifests, prod overlay (release.env), OpenShift overlay
deploy/argocd/           AppProject and Application for the prod zone (signature key ID is a placeholder)
tests/                   policy and release-integrity tests, fixtures
.github/                 CI workflow, CODEOWNERS
```

## Running in the bank

Point the tool images at the internal registry mirror (digests stay the same), set `PIP_INDEX_URL` to the internal PyPI mirror, mount the mirrored DB at `TRIVY_CACHE`, set `COSIGN_KEY` to the KMS reference, and pin the matching public key in the prod agent's configuration. In GitHub, enable branch protection on `main` with "Require review from Code Owners" and at least two approvals, so the dual-control assumptions above hold.
