# Tool Supply-Chain Security

- Container base images and dependencies are pinned (`node:24.14.1-alpine3.21`, `requirements.txt`).
- `verify_artifact_digest()` enforces immutable `sha256:` digest verification before execution.
- CI/CD (`.github/workflows/ci.yml`) runs automated tests, benchmarks, and container builds on every push/PR.
