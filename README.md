# AROCON — Research Software v1.0.0

**Agent Role and Organisational Conformance**

AROCON (Agent Role and Organisational Conformance) assesses cross-stage organisational controls using signed synthetic workflow evidence. The Python assessor and separately implemented SQL reference implementation use the same admitted records and policy semantics. This is research laboratory software, not a production enforcement system.

## Contents
- `src/study.py`: original eight-control study, signature checks and Python/SQL implementations.
- `src/hardened.py`: final eight-/eleven-control admission and expected-policy version guard. `evaluate` is the Python assessor; `compare` is the SQL reference implementation (historical function name preserved).
- `src/study_b.py`, `src/coverage.py`: factorial and supplementary scripted experiment generators.
- `src/live_agent.py`: guarded four-stage model-action harness. The original protocol-v2 runner and dependencies are preserved under `historical_protocol_v2/` for source provenance. The original runner predates the explicit policy-version guard; use the final source for assessment.
- `src/replay_policy_version.py`: read-only replay of archived evidence.
- `src/test_*.py`: 24 regression tests (15 protocol/harness, five policy-version, four control-boundary tests).

## Quick start (Docker)
Prerequisite: Docker Engine or Docker Desktop with Compose v2. Clone the repository (or extract the complete software archive), open a terminal in the directory containing `compose.yaml`, then run:

```sh
docker compose run --build --rm verify
```

The build downloads Python's base image and pinned dependencies. The verification container runs as a non-root user, without network access, exposed ports or writable project files. The synthetic evidence required for offline verification is included, so no separate download, Ollama server, credentials or environment configuration is needed. The console prints the regression results and replay JSON; save the console output if required. A non-zero exit indicates failure. Native verification has passed; the Docker build and runtime have not yet been independently tested on a Docker-enabled host.

## Native fallback
Python 3.13.5 was used for validation. Create/activate a virtual environment, then run:

```sh
python -m pip install -r requirements.txt
python verify.py
```

The wrapper verifies SHA-256 manifests, runs the 24 regression tests, replays the 288 scripted workflows, 2,592 derived variants, 12 model-action scenarios and the separate pilot, and compares the summary to the archived reference. All archived evidence remains unchanged. No new workflows or model requests occur during assessment replay (some regression fixtures use mocks and temporary laboratory keys).

## Optional new model-action experiment (not required for replay)
A separate local Ollama installation providing an OpenAI-compatible endpoint and `qwen3:4b-instruct` is needed. Follow the model provider's applicable licence and terms. Model weights and raw historical model transcripts are not redistributed. Use the native environment and point only at your local laboratory service:

```sh
python src/live_agent.py --base http://127.0.0.1:11434/v1 --model qwen3:4b-instruct --out results/new-run
```

The output directory must not already exist. This starts a **new experiment**, may produce different model actions, and is not a replay of the original model responses. No production services should be used. The default Docker verification deliberately has no network access and does not start Ollama.

## Dataset and citation

The independent dataset deposit, **AROCON: Synthetic Workflow Dataset for Organisational Control Conformance in Role-Specialised AI Workflows**, is maintained separately on Zenodo (version 1.0.0). The repository includes the evidence needed for offline verification. The dataset documentation is in `data/README.md`. Dataset DOI (v1.0.0): [10.5281/zenodo.24679445](https://doi.org/10.5281/zenodo.24679445) ([Zenodo record](https://zenodo.org/records/24679445)). Cite the version-specific dataset record. For software reproducibility, cite the exact repository commit used.

## Licensing

Software licensing and attribution must be confirmed by the rights holders before redistribution. The separate [Zenodo dataset record](https://zenodo.org/records/24679445) specifies the applicable dataset licence. Third-party dependencies and models are subject to their own terms.
