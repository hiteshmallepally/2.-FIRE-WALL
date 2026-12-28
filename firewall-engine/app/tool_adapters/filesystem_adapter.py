from pathlib import Path


def resolve_sandbox_path(relative_path: str, sandbox_root: Path) -> Path:
    root_real = sandbox_root.resolve(strict=True)
    candidate = (root_real / relative_path).resolve()
    if not candidate.is_relative_to(root_real):
        raise PermissionError("Path traversal outside sandbox blocked")
    if candidate.is_symlink():
        raise PermissionError("Symlink escape blocked")
    return candidate
