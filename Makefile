# Agenthof — maintainer convenience targets. Testing and the hermetic e2es are
# plain `go` and `scripts/*.sh` (see CONTRIBUTING.md and .github/workflows). This
# file holds installing the binaries and the real-backend proofs — the combined
# podman containment run (Linux/Lima), the macOS Seatbelt run, the enrolled-agent
# artifact binding runs (podman and Seatbelt), the Rekor v1 anchoring run, the
# embeddings run against a real embeddings server (both Linux/Lima), and the
# memory-store run against a real Qdrant (Linux/Lima, plus Seatbelt on macOS), and
# the governed Drive read against a real Drive (Linux/Lima, plus Seatbelt on macOS) —
# run by judgment on a developer machine, never by CI.
.DEFAULT_GOAL := help
.PHONY: help install build-runtimes acceptance-podman acceptance-seatbelt acceptance-rekor acceptance-embeddings acceptance-memory acceptance-drive acceptance-enroll acceptance-hub acceptance-ask acceptance-ask-model acceptance-ask-model-podman acceptance-rag acceptance-rag-podman acceptance-rag-qdrant acceptance-ask-serve

GO ?= go
UNAME_S ?= $(shell uname -s)
KEEP_FLAG := $(if $(filter 1,$(KEEP)),--keep,)

help:
	@echo "make install          Build and install the agenthof control-plane CLI and the agenthof-tui run viewer."
	@echo "make build-runtimes   Build and install the operator-side runtimes: refexec, refspawn, refbridge."
	@echo "make acceptance-podman [KEEP=1]"
	@echo "    The combined acceptance run on real rootless podman (scripts/e2e-acceptance.sh):"
	@echo "    every door in one governed run, every compartment real — the containment proof."
	@echo "    Linux: runs natively (needs rootless podman). macOS: runs inside the Lima VM"
	@echo "    (deploy/lima; started if needed). KEEP=1 leaves compartments and files for inspection."
	@echo "make acceptance-seatbelt"
	@echo "    The real-backend macOS Seatbelt proof (scripts/e2e-refexec-seatbelt.sh):"
	@echo "    first-hand exec under sandbox-exec — direct network denied, writes scoped,"
	@echo "    off-allowlist refused, ledger verified. macOS only (self-cleans)."
	@echo "make acceptance-enroll"
	@echo "    The enrolled-agent artifact binding on the REAL backends: a signed card's consented"
	@echo "    image digest (podman) or program hash (Seatbelt) is bound at spawn — bound success,"
	@echo "    repointed artifact refused, nothing of it run (scripts/e2e-refspawn.sh,"
	@echo "    scripts/e2e-refspawn-seatbelt.sh). Linux: podman natively. macOS: podman inside the"
	@echo "    Lima VM (started if needed; it runs the tree mounted at /agenthof) and Seatbelt natively."
	@echo "make acceptance-rekor [KEEP=1]"
	@echo "    The real-backend anchoring proof against a REAL Rekor v1 log (scripts/e2e-rekor.sh):"
	@echo "    the audit anchor / verify command path over a podman-compose Rekor stack."
	@echo "    Linux: runs natively (needs rootless podman + podman-compose). macOS: inside the"
	@echo "    Lima VM (started if needed). KEEP=1 leaves the stack and files for inspection."
	@echo "make acceptance-embeddings [KEEP=1]"
	@echo "    The real-backend embeddings proof against a REAL OpenAI-compatible embeddings server"
	@echo "    (scripts/e2e-embeddings.sh): a governed embed, a mismatched-model refusal and a"
	@echo "    no-grant refusal, no external key. Linux: runs natively (needs rootless podman)."
	@echo "    macOS: inside the Lima VM (started if needed). KEEP=1 leaves the server and files."
	@echo "make acceptance-memory [KEEP=1]"
	@echo "    The real-backend memory-store proof: the governed memory MCP server on the embedded"
	@echo "    backend and on a REAL Qdrant (digest-pinned), with a seam proof that both return the"
	@echo "    same top-k ids and scores (scripts/e2e-memory.sh). Linux: podman natively. macOS: podman"
	@echo "    inside the Lima VM (started if needed) plus the native Seatbelt store-file falsifier"
	@echo "    (scripts/e2e-memory-seatbelt.sh). KEEP=1 leaves the Qdrant container and files."
	@echo "make acceptance-hub HUB_DIR=<hub checkout>"
	@echo "    A signed hub agent run CONTAINED under the real macOS Seatbelt backend"
	@echo "    (scripts/e2e-hub-seatbelt.sh): its pinned program hash is bound at spawn, one governed"
	@echo "    chat call, a repointed binary refused. macOS only; needs the hub's pinned Go toolchain"
	@echo "    first on PATH. Skips cleanly when HUB_DIR is unset."
	@echo "make acceptance-ask HUB_DIR=<hub checkout>"
	@echo "    agenthof ask end to end under the real macOS Seatbelt backend"
	@echo "    (scripts/e2e-ask-seatbelt.sh): the classifier and the answering agent, both signed hub"
	@echo "    agents, each run contained; the answer, the receipt, the config-dir read denial and a"
	@echo "    repointed-binary refusal. macOS only; same toolchain note and skip as acceptance-hub."
	@echo "make acceptance-ask-serve HUB_DIR=<hub checkout>"
	@echo "    The serve-backed governed ask with verified dex invokers (scripts/e2e-ask-serve-dex.sh):"
	@echo "    pause on the pick, resume, the full answer to the asking invoker only, another invoker"
	@echo "    refused with 403, the consent on the ledger. Needs docker; macOS only; skips cleanly"
	@echo "    like acceptance-ask. By judgment, NEVER CI."
	@echo "make acceptance-ask-model HUB_DIR=<hub checkout>"
	@echo "    agenthof ask end to end under the real macOS Seatbelt backend with a REAL model"
	@echo "    (scripts/e2e-ask-model-seatbelt.sh): scripts/local-round-trip.sh stands up LiteLLM in"
	@echo "    front of Ollama (llama3.2:3b); asserts ledger facts, not content, the gateway key in no"
	@echo "    ledger or artifact, and a fail-closed refusal with the model backend down. By judgment,"
	@echo "    NEVER CI. Needs Docker, Ollama, go1.27.5 first on PATH; skips cleanly when unset/absent."
	@echo "make acceptance-ask-model-podman [HUB_DIR=<hub checkout>]"
	@echo "    The Linux sibling of acceptance-ask-model: agenthof ask with a real model CONTAINED"
	@echo "    under the real rootless-podman backend, the leaf bound by OCI image digest"
	@echo "    (scripts/e2e-ask-model-podman.sh). Linux: runs natively (needs podman 4.9.3). macOS:"
	@echo "    inside the Lima VM (started if needed), Ollama on the host. The hub is cloned at its"
	@echo "    tag when HUB_DIR is unset. By judgment, NEVER CI; skips cleanly when prerequisites are absent."
	@echo "make acceptance-rag HUB_DIR=<hub checkout> [KEEP=1]"
	@echo "    The grounded retrieval loop through agenthof ask under the real macOS Seatbelt backend"
	@echo "    (scripts/e2e-rag-seatbelt.sh): rag-gnotes-ingest, rag-retrieve and rag-research from the hub,"
	@echo "    a fake Drive and memory store, the grounding proof and its falsifiers. By judgment, NEVER"
	@echo "    CI; needs the rag-* hub agents to exist. macOS only; same toolchain note and skip as"
	@echo "    acceptance-hub. KEEP=1 leaves the scratch directories."
	@echo "make acceptance-rag-podman HUB_DIR=<hub checkout> [KEEP=1]"
	@echo "    The Linux sibling of acceptance-rag: the grounded retrieval loop with every leaf"
	@echo "    CONTAINED under rootless podman, bound by OCI image digest (scripts/e2e-rag-podman.sh)."
	@echo "    By judgment, NEVER CI; needs the rag OCI images (hub v0.1.7+). Linux: runs natively"
	@echo "    (needs podman 4.9.3). macOS: boots the Lima VM and runs it there."
	@echo "make acceptance-rag-qdrant HUB_DIR=<hub checkout> [RAG_QDRANT_PORT=6399] [KEEP=1]"
	@echo "    The RAG loop against a REAL Qdrant container over the folder provider and the demo"
	@echo "    corpus (scripts/e2e-rag-qdrant-seatbelt.sh): the Gemini note layouts parsed and dated"
	@echo "    end to end, the date-range filter through Qdrant, and the notes-dir containment"
	@echo "    falsifier. By judgment, NEVER CI; needs docker or podman. macOS only."
	@echo "make acceptance-drive [KEEP=1]"
	@echo "    The real-backend governed Drive read (scripts/e2e-drive.sh): a Drive-reading agent"
	@echo "    through the tool door against the real Drive API. Linux: podman natively. macOS: podman"
	@echo "    inside the Lima VM (started if needed) plus the native Seatbelt containment leg"
	@echo "    (scripts/e2e-drive-seatbelt.sh, which fails if the network is unreachable). KEEP=1 leaves files."
	@echo "    Needs DRIVE_MCP_DIR (a pre-vetted, pinned Drive MCP install), the GOOGLE_* credential and the"
	@echo "    DRIVE_E2E_* fixture vars: on macOS set them INSIDE the Lima VM (a mode-0600 env file sourced by"
	@echo "    its login shell), NEVER in the macOS host shell."

install:
	$(GO) install ./cmd/agenthof ./cmd/agenthof-tui
	@echo "installed agenthof (the control-plane CLI) and agenthof-tui (the terminal run viewer) to the Go bin dir — ensure it is on PATH."

# The runtimes run on the host and drive rootless podman to create compartments;
# refbox is not here because it is a container IMAGE, not a binary (build it with
# podman from deploy/refbox/Containerfile[.python], or 'deploy/lima/lima.sh build').
build-runtimes:
	$(GO) install ./deploy/refexec ./deploy/refspawn ./deploy/refbridge
	@echo "installed refexec, refspawn, refbridge to the Go bin dir."
	@echo "note: refbox is a container image, not a binary — see deploy/refbox/Containerfile[.python]."

acceptance-podman:
ifeq ($(UNAME_S),Linux)
	@command -v podman >/dev/null || { echo "make acceptance-podman: podman is not installed (rootless podman is required)"; exit 1; }
	scripts/e2e-acceptance.sh $(KEEP_FLAG)
else ifeq ($(UNAME_S),Darwin)
	deploy/lima/lima.sh up
	deploy/lima/lima.sh e2e acceptance $(KEEP_FLAG)
else
	@echo "make acceptance-podman: unsupported host $(UNAME_S) — run scripts/e2e-acceptance.sh on a Linux host with rootless podman"; exit 1
endif

# The macOS Seatbelt backend needs no container runtime: refexec confines each
# command with /usr/bin/sandbox-exec. macOS-only — the sibling of the podman
# combined run above, and like it local/by-judgment, never CI.
acceptance-seatbelt:
ifeq ($(UNAME_S),Darwin)
	@command -v sandbox-exec >/dev/null || { echo "make acceptance-seatbelt: sandbox-exec not found (macOS required)"; exit 1; }
	scripts/e2e-refexec-seatbelt.sh
else
	@echo "make acceptance-seatbelt: the Seatbelt backend is macOS-only — run on a Mac (unsupported host $(UNAME_S))"; exit 1
endif

# The artifact binding proof: an enrolled agent's spawn is bound to the digest or
# program hash its signed card consented to, on the real runtime (podman) and the
# real sandbox launch (Seatbelt). Each script covers the scenarios of its own
# backend; on Linux only podman applies, on macOS podman runs in the Lima VM and
# Seatbelt natively. Like the runs above, local/by-judgment, never CI.
acceptance-enroll:
ifeq ($(UNAME_S),Linux)
	@command -v podman >/dev/null || { echo "make acceptance-enroll: podman is not installed (rootless podman is required)"; exit 1; }
	scripts/e2e-refspawn.sh
else ifeq ($(UNAME_S),Darwin)
	@command -v sandbox-exec >/dev/null || { echo "make acceptance-enroll: sandbox-exec not found (macOS required)"; exit 1; }
	deploy/lima/lima.sh up
	deploy/lima/lima.sh e2e refspawn
	scripts/e2e-refspawn-seatbelt.sh
else
	@echo "make acceptance-enroll: unsupported host $(UNAME_S) — run scripts/e2e-refspawn.sh on a Linux host with rootless podman"; exit 1
endif

# The Rekor v1 anchoring proof drives the binary's anchor command path (audit
# anchor / verify) against a REAL transparency log (deploy/rekor/docker-compose.yml)
# over podman-compose. Linux/Lima like the podman combined run above, and like it
# local/by-judgment, never CI.
acceptance-rekor:
ifeq ($(UNAME_S),Linux)
	@command -v podman >/dev/null || { echo "make acceptance-rekor: podman is not installed (rootless podman + podman-compose are required)"; exit 1; }
	scripts/e2e-rekor.sh $(KEEP_FLAG)
else ifeq ($(UNAME_S),Darwin)
	deploy/lima/lima.sh up
	deploy/lima/lima.sh e2e rekor $(KEEP_FLAG)
else
	@echo "make acceptance-rekor: unsupported host $(UNAME_S) — run scripts/e2e-rekor.sh on a Linux host with rootless podman + podman-compose"; exit 1
endif

# The embeddings proof drives a governed embed through the model door against a REAL
# OpenAI-compatible embeddings server (a pinned container, no external key). Linux/Lima
# like the runs above, and like them local/by-judgment, never CI.
acceptance-embeddings:
ifeq ($(UNAME_S),Linux)
	@command -v podman >/dev/null || { echo "make acceptance-embeddings: podman is not installed (rootless podman is required)"; exit 1; }
	scripts/e2e-embeddings.sh $(KEEP_FLAG)
else ifeq ($(UNAME_S),Darwin)
	deploy/lima/lima.sh up
	deploy/lima/lima.sh e2e embeddings $(KEEP_FLAG)
else
	@echo "make acceptance-embeddings: unsupported host $(UNAME_S) — run scripts/e2e-embeddings.sh on a Linux host with rootless podman"; exit 1
endif

# The memory-store proof runs the governed memory MCP server against a REAL Qdrant
# (a digest-pinned container on loopback) beside the embedded backend, and proves
# the two agree. On macOS the embedded store file's confinement is also proven on
# the real Seatbelt sandbox. Linux/Lima like the runs above, and like them
# local/by-judgment, never CI.
acceptance-memory:
ifeq ($(UNAME_S),Linux)
	@command -v podman >/dev/null || { echo "make acceptance-memory: podman is not installed (rootless podman is required)"; exit 1; }
	scripts/e2e-memory.sh $(KEEP_FLAG)
else ifeq ($(UNAME_S),Darwin)
	@command -v sandbox-exec >/dev/null || { echo "make acceptance-memory: sandbox-exec not found (macOS required)"; exit 1; }
	deploy/lima/lima.sh up
	deploy/lima/lima.sh e2e memory $(KEEP_FLAG)
	scripts/e2e-memory-seatbelt.sh
else
	@echo "make acceptance-memory: unsupported host $(UNAME_S) — run scripts/e2e-memory.sh on a Linux host with rootless podman"; exit 1
endif

# The governed Drive read runs the Drive-reading agent through the tool door against
# the real Drive API. On macOS the containment is also proven on the real Seatbelt
# sandbox; DRIVE_SEATBELT_REQUIRE_NET=1 makes that leg fail, not skip, when the
# network is unreachable. Linux/Lima like the runs above, and like them
# local/by-judgment, never CI. On macOS the real Google credential, the fixture vars
# and DRIVE_MCP_DIR must be set INSIDE the Lima VM (e.g. a mode-0600 env file sourced
# by its login shell), never exported in the host shell: that would not reach the VM,
# and a credential left on the host (a shell rc or env file) is readable by the Seatbelt
# compartment's host-wide file reads unless it sits under the confiner's deny_read.
acceptance-drive:
ifeq ($(UNAME_S),Linux)
	@command -v podman >/dev/null || { echo "make acceptance-drive: podman is not installed (rootless podman is required)"; exit 1; }
	scripts/e2e-drive.sh $(KEEP_FLAG)
else ifeq ($(UNAME_S),Darwin)
	@command -v sandbox-exec >/dev/null || { echo "make acceptance-drive: sandbox-exec not found (macOS required)"; exit 1; }
	deploy/lima/lima.sh up
	deploy/lima/lima.sh e2e drive $(KEEP_FLAG)
	DRIVE_SEATBELT_REQUIRE_NET=1 scripts/e2e-drive-seatbelt.sh
else
	@echo "make acceptance-drive: unsupported host $(UNAME_S) — run scripts/e2e-drive.sh on a Linux host with rootless podman"; exit 1
endif

# A hub agent (signed card, reproducible build) governed under the real macOS
# Seatbelt backend. Local/by-judgment, never CI; the script skips cleanly without
# HUB_DIR, off macOS, or on a toolchain that does not reproduce the card's hash.
acceptance-hub:
	scripts/e2e-hub-seatbelt.sh

# agenthof ask governed end to end under the real macOS Seatbelt backend, from two
# signed hub agents. Local/by-judgment, never CI; skips cleanly like acceptance-hub.
acceptance-ask:
	scripts/e2e-ask-seatbelt.sh

# The serve-backed governed ask with verified (dex) invokers: pause on the pick, resume,
# the full answer to the asking invoker only, 403 for anyone else, the consent on the
# ledger. Real dex (docker) and the real macOS Seatbelt backend; skips cleanly like
# acceptance-ask. Local/by-judgment, NEVER CI.
acceptance-ask-serve:
	scripts/e2e-ask-serve-dex.sh

# agenthof ask with a real model (Ollama via LiteLLM) under the real macOS Seatbelt
# backend; setup comes from scripts/local-round-trip.sh. Local/by-judgment, never CI.
acceptance-ask-model:
	scripts/e2e-ask-model-seatbelt.sh

# agenthof ask with a real model (Ollama via LiteLLM) CONTAINED under the real
# rootless-podman backend on Linux: the Linux sibling of acceptance-ask-model, the
# leaf bound by OCI image digest. Local/by-judgment, NEVER CI (the real-container
# rule). The hub is cloned at its tag inside the run; Ollama runs on the host.
acceptance-ask-model-podman:
ifeq ($(UNAME_S),Linux)
	@command -v podman >/dev/null || { echo "make acceptance-ask-model-podman: podman is not installed (rootless podman 4.9.3 is required)"; exit 1; }
	scripts/e2e-ask-model-podman.sh
else ifeq ($(UNAME_S),Darwin)
	deploy/lima/lima.sh up
	deploy/lima/lima.sh e2e ask-model
else
	@echo "make acceptance-ask-model-podman: unsupported host $(UNAME_S) — run scripts/e2e-ask-model-podman.sh on a Linux host with rootless podman 4.9.3"; exit 1
endif

# The grounded RAG loop under the real rootless-podman backend on Linux, every leaf
# bound by OCI image digest — the Linux sibling of acceptance-rag. By judgment, NEVER
# CI (the real-container rule); needs the rag OCI images (hub v0.1.7+). HUB_DIR is the
# hub checkout; KEEP=1 leaves the scratch directories and the store.
acceptance-rag-podman:
ifeq ($(UNAME_S),Linux)
	@command -v podman >/dev/null || { echo "make acceptance-rag-podman: podman is not installed (rootless podman 4.9.3 is required)"; exit 1; }
	RAG_PODMAN_REQUIRE=1 HUB_DIR=$(HUB_DIR) KEEP=$(KEEP) scripts/e2e-rag-podman.sh
else ifeq ($(UNAME_S),Darwin)
	deploy/lima/lima.sh up
	deploy/lima/lima.sh e2e rag
else
	@echo "make acceptance-rag-podman: unsupported host $(UNAME_S) — run scripts/e2e-rag-podman.sh on a Linux host with rootless podman 4.9.3"; exit 1
endif

# The grounded RAG loop (ingest, retrieve, research) through agenthof ask under the
# real macOS Seatbelt backend, from the signed rag-* hub agents. By judgment, NEVER CI
# (the standing real-sandbox rule); it cannot pass until the hub agents exist. HUB_DIR
# is the hub checkout; KEEP=1 leaves the scratch directories and the store.
acceptance-rag:
	KEEP=$(KEEP) scripts/e2e-rag-seatbelt.sh

# The RAG loop against a REAL Qdrant container over the folder provider + demo
# corpus (the Gemini layouts, the date filter through Qdrant, the notes-dir
# falsifier). By judgment, NEVER CI; needs docker or podman + the rag-* hub agents.
acceptance-rag-qdrant:
	KEEP=$(KEEP) scripts/e2e-rag-qdrant-seatbelt.sh
