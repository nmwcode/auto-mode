#!/usr/bin/env python3
"""Shared utilities imported by auto_mode_classifier.py."""

import re


SENSITIVE_PATH_PATTERNS = [
    r"\.env$",
    r"\.env\.",
    r"credentials",
    r"secrets?\.",
    r"private_key",
    r"id_rsa",
    r"id_ed25519",
    r"\.pem$",
    r"\.p12$",
    r"\.pfx$",
]


def is_sensitive_path(file_path: str) -> bool:
    normalized = file_path.lower()
    return any(re.search(p, normalized) for p in SENSITIVE_PATH_PATTERNS)


def _collect_file_paths(tool_input: dict) -> list[str]:
    paths = [tool_input.get("file_path", "")] + [
        e.get("file_path", "") for e in tool_input.get("edits", [])
    ]
    return [p for p in paths if p]


def is_safe_write(tool_input: dict) -> bool:
    return not any(is_sensitive_path(fp) for fp in _collect_file_paths(tool_input))


SAFE_BASH_COMMANDS = [
    r"^find\b",
    r"^ls\b",
    r"^pwd\b",
    r"^cd\b",
    r"^echo\b",
    r"^cat\b(?!.*>)",
    r"^head\b",
    r"^tail\b",
    r"^wc\b",
    r"^which\b",
    r"^whereis\b",
    r"^type\b",
    r"^file\b",
    r"^stat\b",
    r"^git\s+(status|log|diff|show|branch|tag|checkout|fetch|pull)\b",
    r"^git\s+remote\s+-v\b",
    r"^git\s+add\b",
    r"^git\s+commit\b",
    r"^git\s+stash\b",
    r"^git\s+revert\b",
    r"^git\s+push(?!\s+--force)(?!\s+-f)(?!\s+\S+\s+(main|master)\b)\b",
    r"^npm\s+(list|ls|outdated|view)\b",
    r"^pip\s+(list|show|freeze)\b",
    r"^uv\s+(pip\s+list|tree)\b",
    r"^python\s+--version\b",
    r"^node\s+--version\b",
    r"^npm\s+--version\b",
    r"^docker\s+ps\b",
    r"^docker\s+images\b",
    r"^docker\s+inspect\b",
    r"^docker\s+logs\b",
    r"^docker\s+version\b",
    r"^ps\s+aux\b",
    r"^pgrep\b",
    r"^lsof\b",
    r"^doppler\s+secrets\s+get\b",
    r"^railway\s+status\b",
    r"^railway\s+logs\b",
    r"^railway\s+variables\b",
    r"^railway\s+whoami\b",
    r"^curl\s+.*https?://(localhost|127\.0\.0\.1)(:\d+)?(/|$|\s)",

    # Package manager run - common dev targets only
    r"^pnpm\s+(run\s+)?(dev|test|lint|build|check|format|typecheck|type-check|start|watch|preview)\b",
    r"^npm\s+run\s+(dev|test|lint|build|check|format|typecheck|type-check|start|watch|preview)\b",
    r"^npm\s+(test|start)\b",
    r"^bun\s+(run\s+)?(dev|test|lint|build|check|format|start|watch|preview)\b",
    r"^yarn\s+(run\s+)?(dev|test|lint|build|check|format|start|watch|preview)\b",

    # Rust / Go / Python build+test
    r"^cargo\s+(build|test|check|clippy|fmt|run)\b",
    r"^go\s+(build|test|run|vet|fmt)\b",
    r"^pytest\b",
    r"^python\s+-m\s+pytest\b",
    r"^python\s+-m\s+unittest\b",

    # Make (common safe targets)
    r"^make\s+(build|test|lint|check|fmt|format|clean|install|dev)\b",

    # DB / migration tooling (read-only)
    r"^prisma\s+(generate|validate|format|studio)\b",
    r"^prisma\s+migrate\s+(status|diff)\b",
]


def is_safe_bash_command(command: str) -> bool:
    if not command:
        return False

    normalized = command.strip()

    if '||' in normalized or ';' in normalized:
        return False

    if '|' in normalized:
        first_cmd = normalized.split('|')[0].strip()
        return is_safe_bash_command(first_cmd)

    if '&&' in normalized:
        commands = [cmd.strip() for cmd in normalized.split('&&')]
        return all(is_safe_bash_command(cmd) for cmd in commands)

    dangerous_git_flags = [
        r'--no-verify',
        r'--force(-with-lease)?',
        r'-f\b',
        r'--no-edit',
    ]
    if normalized.startswith('git '):
        for flag in dangerous_git_flags:
            if re.search(flag, normalized):
                return False

    destructive_git_ops = [
        r'^git\s+reset',
        r'^git\s+clean\s+.*-f',
        r'^git\s+rebase\s+-i',
        r'^git\s+checkout\s+\.',
        r'^git\s+restore\b',
    ]
    for pattern in destructive_git_ops:
        if re.search(pattern, normalized):
            return False

    for pattern in SAFE_BASH_COMMANDS:
        if re.search(pattern, normalized):
            return True

    return False
