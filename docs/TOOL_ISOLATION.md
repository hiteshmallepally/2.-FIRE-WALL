# Tool Isolation Architecture

- Untrusted tools execute in isolated sandboxes (`ToolIsolationProfile`: non-root, `read_only_root=True`, `network_disabled=True`, `drop_capabilities=("ALL",)`, `pids_limit=32`, `memory_limit_mb=256`, `cpu_quota=0.5`).
- No Docker socket or host secrets are mounted into tool containers.
- **Limitation**: Standard Linux containers share the host kernel; for high-risk workloads, deploy with gVisor or Firecracker.
