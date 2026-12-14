"""Resolve scan targets and their stable project-level context."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .git import GitError, repo_root, resolve_lexical_git_target


@dataclass(frozen=True)
class ScanContext:
    project_root: Path
    target: Path
    relative_target: str
    config_path: Path
    baseline_path: Path
    source: str
    ref: str | None
    is_full_scope: bool
    scope_label: str


def resolve_scan_context(
    target: Path,
    *,
    config_arg: Path | str | None = None,
    baseline_arg: Path | str | None = None,
    staged: bool = False,
    history: bool = False,
    ref: str | None = None,
) -> ScanContext:
    """Resolve a target against its Git root or nearest Prompt-Recon project marker."""
    requested = Path(target)
    lexical_target = Path(os.path.abspath(requested))
    git_mode = staged or history
    resolved_target = lexical_target if git_mode else requested.resolve()
    exists = resolved_target.exists() and (resolved_target.is_file() or resolved_target.is_dir())
    if not exists and not git_mode:
        raise ValueError(f"scan target does not exist: {target}")
    if exists and not git_mode:
        start_dir = resolved_target.parent if resolved_target.is_file() else resolved_target
    else:
        # Do not let a worktree symlink (including an intermediate directory
        # symlink) choose which repository supplies staged/history data.
        ancestor = lexical_target if not lexical_target.is_symlink() else lexical_target.parent
        while ancestor != ancestor.parent and (not ancestor.is_dir() or ancestor.is_symlink()):
            ancestor = ancestor.parent
        start_dir = ancestor.resolve()

    project_root: Path | None = None
    lexical_base: Path | None = None
    if git_mode:
        try:
            project_root, lexical_base = resolve_lexical_git_target(lexical_target)
        except (GitError, FileNotFoundError):
            pass
    else:
        try:
            project_root = repo_root(start_dir).resolve()
        except (GitError, FileNotFoundError):
            pass

    ancestors = (start_dir, *start_dir.parents)
    if project_root is None:
        for ancestor in ancestors:
            if (ancestor / ".promptrecon.toml").exists() or (ancestor / ".promptrecon.baseline.json").exists():
                project_root = ancestor
                break

    if project_root is None:
        if not exists:
            raise ValueError(f"scan target does not exist: {target}")
        project_root = start_dir

    # Preserve the historical non-Git fallback for partial-scope commands.
    # Git targets use the lexical Git anchor above; this branch applies only
    # when no repository root could be resolved.
    if git_mode and lexical_base is None and (lexical_target == project_root or project_root in lexical_target.parents):
        lexical_base = project_root

    if git_mode:
        if lexical_base is None:
            raise ValueError(f"scan target is outside project root: {target}")
        relative_target = "." if lexical_target == lexical_base else lexical_target.relative_to(lexical_base).as_posix()
        resolved_target = project_root if relative_target == "." else project_root / relative_target
    else:
        try:
            relative_target = "." if resolved_target == project_root else resolved_target.relative_to(project_root).as_posix()
        except ValueError as exc:
            raise ValueError(f"scan target is outside project root: {target}") from exc
    source = "staged" if staged else "history" if history else "worktree"
    full_scope = source == "worktree" and resolved_target == project_root
    if staged:
        scope_label = "staged"
    elif history:
        scope_label = "history"
    elif not git_mode and resolved_target.is_file():
        scope_label = "single-file"
    elif resolved_target != project_root:
        scope_label = "subdirectory"
    else:
        scope_label = "worktree"
    config_path = Path(config_arg) if config_arg is not None else project_root / ".promptrecon.toml"
    baseline_path = Path(baseline_arg) if baseline_arg is not None else project_root / ".promptrecon.baseline.json"
    return ScanContext(
        project_root=project_root,
        target=resolved_target,
        relative_target=relative_target,
        config_path=config_path,
        baseline_path=baseline_path,
        source=source,
        ref=ref if history else None,
        is_full_scope=full_scope,
        scope_label=scope_label,
    )


def baseline_owner_root(baseline_path: Path) -> Path | None:
    """Return the project that owns a baseline when its location identifies one."""
    resolved_path = baseline_path.resolve()
    parent = resolved_path.parent
    ancestor = parent
    while not ancestor.exists() and ancestor.parent != ancestor:
        ancestor = ancestor.parent
    ancestor = ancestor.resolve()
    try:
        return repo_root(ancestor).resolve()
    except (GitError, FileNotFoundError):
        for candidate in (ancestor, *ancestor.parents):
            if (candidate / ".promptrecon.toml").exists() or (candidate / ".promptrecon.baseline.json").exists():
                return candidate
        if resolved_path.name == ".promptrecon.baseline.json":
            return parent
    return None
