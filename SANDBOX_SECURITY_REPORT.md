# Sandbox Security Report

## 1. Isolation Boundary & Safe Fallback
- `ToolIsolationProfile` (`firewall-engine/app/isolation/sandbox_runner.py`) defines non-root, `read_only_root=True`, `network_disabled=True`, `drop_capabilities=("ALL",)`, `no_new_privileges=True`, `pids_limit=32`, `memory_limit_mb=256`, `cpu_quota=0.5`.
- `require_isolated_runtime(runtime_available=False)` fails closed and disables untrusted execution rather than falling back to in-process execution.

## 2. Test & Verification Status
- **Python Unit Tests**: `firewall-engine/tests/test_tool_isolation_supply_chain.py` (`NOT TESTED` on this host — no Python 3.11+ runtime).
- **Live Container Adversarial Tests**: `NOT TESTED` (requires Linux/Docker daemon with seccomp/AppArmor/cgroups).
- **Known Limitation**: Standard Docker containers share the host kernel; high-risk multi-tenant workloads require gVisor or Firecracker.
