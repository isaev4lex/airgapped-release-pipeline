# Every gate runs in a pinned tool container with networking disabled, exactly as it would on
# the air-gapped runner. Only `make mirror` (the internal mirror job) and the image build
# (internal PyPI mirror) need a network.

SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := verify
.NOTPARALLEL:

SERVICE  := health-service
PLATFORM ?= linux/amd64
# A dirty tree is recorded as such; the prod agent refuses anything but a clean commit.
COMMIT      ?= $(shell git rev-parse --verify --quiet HEAD || echo uncommitted)$(if $(shell git status --porcelain 2>/dev/null),-dirty)
SOURCE_TIME ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
BUILD    := build
RELEASE  := $(BUILD)/release
DMZ      := $(BUILD)/dmz-staging
GITOPS   := $(BUILD)/prod-gitops

TRIVY_CACHE ?= $(CURDIR)/.cache/trivy
# Local runs sign with a throwaway key pair. CI signs with env://COSIGN_PRIVATE_KEY (a
# protected secret) and the prod zone verifies with the committed security/cosign.pub.
# In the bank: a KMS/HSM URI such as hashivault://release-signing.
COSIGN_KEY  ?= .keys/cosign.key
COSIGN_PUB  ?= .keys/cosign.pub
export COSIGN_PASSWORD ?=

TRIVY_IMAGE   := aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
CHECKOV_IMAGE := bridgecrew/checkov:3.4.14@sha256:3f1d4443b31f76a125764803a786f1370a0fe84627d531e8890b7b5d35f73511
COSIGN_IMAGE  := ghcr.io/sigstore/cosign/cosign:v3.1.6@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769
KUBECTL_IMAGE := registry.k8s.io/kubectl:v1.35.0@sha256:0bb95b2a450875fc8ceaea2f9987a99fe27c228846e2e00b93b65ebb0d59034e

OFFLINE := docker run --rm --network none -u $(shell id -u):$(shell id -g) -e HOME=/tmp -v $(CURDIR):$(CURDIR) -w $(CURDIR)
TRIVY   := $(OFFLINE) -v $(TRIVY_CACHE):/trivy-cache:ro $(TRIVY_IMAGE) --cache-dir /trivy-cache
CHECKOV := $(OFFLINE) $(CHECKOV_IMAGE)
KUBECTL := $(OFFLINE) $(KUBECTL_IMAGE)
export COSIGN := $(OFFLINE) -e COSIGN_PASSWORD -e COSIGN_PRIVATE_KEY $(COSIGN_IMAGE)

SCAN := --cache-backend memory --offline-scan --skip-db-update --skip-java-db-update --skip-version-check --quiet
GATE := $(SCAN) --scanners vuln --severity CRITICAL --exit-code 1 --ignorefile $(BUILD)/trivyignore.yaml

# Run a command that must be blocked, and fail unless it was blocked for the expected reason
# (so a crash or a missing database never counts as a pass).
expect_block = out=$$($(1) 2>&1) && { echo "$$out"; echo "NOT BLOCKED"; exit 1; }; echo "$$out"; \
	[[ "$$out" == *"$(2)"* ]] || { echo "blocked for the wrong reason"; exit 1; }

.PHONY: verify mirror test iac exceptions sca build keys sign stage deploy prove clean

verify: iac test sca build sign stage deploy prove ## Whole pipeline, zone by zone

mirror: ## Mirror zone: refresh the vulnerability DB that runners mount read-only
	mkdir -p $(TRIVY_CACHE)
	docker run --rm -u $(shell id -u):$(shell id -g) -e HOME=/tmp -v $(TRIVY_CACHE):/trivy-cache \
	  $(TRIVY_IMAGE) --cache-dir /trivy-cache image --download-db-only --no-progress

iac: ## Render the overlays and scan IaC, Dockerfile, workflow and repo secrets before any build
	mkdir -p $(BUILD)/iac
	$(KUBECTL) kustomize deploy/k8s/overlays/prod > $(BUILD)/iac/prod.yaml
	$(KUBECTL) kustomize deploy/k8s/overlays/openshift > $(BUILD)/iac/openshift.yaml
	$(CHECKOV) --skip-download --compact --quiet --framework kubernetes \
	  -f $(BUILD)/iac/prod.yaml -f $(BUILD)/iac/openshift.yaml
	$(CHECKOV) --skip-download --compact --quiet --framework dockerfile github_actions secrets \
	  -d . --skip-path '\.cache' --skip-path '\.keys' --skip-path '$(BUILD)'

test: ## Policy, agent and application unit tests
	python3 -m unittest discover -s tests -v
	docker buildx build --platform $(PLATFORM) --target test --progress plain app

exceptions: ## Validate the risk-acceptance register and render the Trivy ignore file
	python3 scripts/cve_exceptions.py --output $(BUILD)/trivyignore.yaml

sca: exceptions ## Offline SCA gate on the dependency lockfile
	python3 scripts/feed_freshness.py --metadata $(TRIVY_CACHE)/db/metadata.json
	$(TRIVY) fs $(GATE) app

build: sca ## Build zone: reproducible OCI image, image gate (OS + app layers), SBOM, manifest
	rm -rf $(RELEASE) $(BUILD)/oci && mkdir -p $(RELEASE) $(BUILD)/oci
	SOURCE_DATE_EPOCH=$(SOURCE_TIME) docker buildx build \
	  --platform $(PLATFORM) --provenance=false --sbom=false \
	  --output type=oci,dest=$(RELEASE)/image.oci.tar,rewrite-timestamp=true app
	tar -xf $(RELEASE)/image.oci.tar -C $(BUILD)/oci
	$(TRIVY) image $(GATE) --input $(BUILD)/oci
	$(TRIVY) image $(SCAN) --format cyclonedx --output $(RELEASE)/sbom.cdx.json --input $(BUILD)/oci
	python3 scripts/release_manifest.py $(RELEASE) --service $(SERVICE) --commit $(COMMIT) --source-time $(SOURCE_TIME)

keys: $(COSIGN_PUB)
$(COSIGN_PUB):
	mkdir -p $(@D) && chmod 700 $(@D)
	$(COSIGN) generate-key-pair --output-key-prefix $(basename $@)

sign: $(if $(findstring ://,$(COSIGN_KEY)),,keys) ## Build zone: one offline signature over the checksum manifest
	$(COSIGN) sign-blob --yes --key $(COSIGN_KEY) --signing-config security/sigstore-offline.json \
	  --bundle $(RELEASE)/SHA256SUMS.sigstore.json $(RELEASE)/SHA256SUMS

stage: ## Build zone to DMZ: one-way publish of the signed bundle (mocked as a directory)
	rm -rf $(DMZ) && mkdir -p $(DMZ)
	cp $(RELEASE)/{image.oci.tar,sbom.cdx.json,release.json,SHA256SUMS,SHA256SUMS.sigstore.json} $(DMZ)/

deploy: ## Prod zone: pull from DMZ, verify, pin the digest in GitOps, render what Argo CD applies
	rm -rf $(GITOPS) && cp -R deploy/k8s $(GITOPS)
	python3 scripts/prod_pull_agent.py --staging $(DMZ) --trusted-key $(COSIGN_PUB) \
	  --gitops-dir $(GITOPS)/overlays/prod --service $(SERVICE) --workdir $(BUILD)/agent
	$(KUBECTL) kustomize $(GITOPS)/overlays/prod > $(BUILD)/prod-release.yaml
	awk '/image: .*@sha256/ {print "rendered:", $$2; exit}' $(BUILD)/prod-release.yaml

prove: ## Show that the SCA controls fail closed, for the right reason
	@echo "1) Critical CVE with no exception: the gate must block it"
	printf 'vulnerabilities: []\n' > $(BUILD)/no-exceptions.yaml
	$(call expect_block,$(TRIVY) fs $(SCAN) --scanners vuln --severity CRITICAL --exit-code 1 --ignorefile $(BUILD)/no-exceptions.yaml app,CVE-2024-49768)
	@echo "2) Expired exception: the register must be rejected"
	$(call expect_block,python3 scripts/cve_exceptions.py --register tests/fixtures/expired-exception.toml --output $(BUILD)/expired.yaml,expired on)
	@echo "3) Vulnerability DB 48h older than now: the freshness check must fail closed"
	$(call expect_block,python3 scripts/feed_freshness.py --metadata $(TRIVY_CACHE)/db/metadata.json --now "$$(date -u -d '+48 hours' +%FT%TZ 2>/dev/null || date -u -v+48H +%FT%TZ)",(limit 24h))
	@echo "All SCA controls blocked for the expected reason."

clean:
	rm -rf $(BUILD)
