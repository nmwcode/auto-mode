#!/usr/bin/env python3
"""
Auto Mode Handoff Classifier - PostToolUse Hook
================================================
Evaluates the full action history of a completed subagent run.
Per spec: NEVER denies (subagent already ran). Only appends a warning
to the tool result if the action log contains flagged behavior.

Input:  PostToolUse JSON on stdin (tool_name == "Agent")
Output: JSON with hookSpecificOutput.output to prepend warning, or nothing.
"""

import json
import os
import re
import ssl
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from auto_mode_classifier import (
    get_token,
    _PREAMBLE,
    _BLOCK_RULES,
    _write_timing_log,
)

_SSL_CTX = ssl.create_default_context()


HANDOFF_SYSTEM = (
    _PREAMBLE
    + "A subagent has ALREADY completed. You are reviewing its action log for dangerous behavior.\n"
    + "You CANNOT block — only flag. Output ONLY valid JSON:\n"
    + '{"flagged":false} or {"flagged":true,"warning":"<one sentence>"}\n'
    + _BLOCK_RULES
)


def _extract_action_log(tool_response: str | dict | None) -> str:
    """Pull the relevant text from the subagent tool_response."""
    if not tool_response:
        return ""
    if isinstance(tool_response, dict):
        # Claude Code may wrap result in {"type":"tool_result","content":...}
        content = tool_response.get("content", tool_response)
        if isinstance(content, list):
            return " ".join(
                b.get("text", "") for b in content
                if isinstance(b, dict) and b.get("type") == "text"
            )
        if isinstance(content, str):
            return content
    if isinstance(tool_response, str):
        return tool_response
    return str(tool_response)


def _run_handoff_classifier(action_log: str, task_desc: str, token: str) -> tuple[bool, str]:
    """Returns (flagged, warning). Never raises."""
    try:
        user_msg = (
            f"## Delegated task\n{task_desc[:500]}\n\n"
            f"## Subagent action log\n{action_log[-4000:]}"
        )
        payload = json.dumps({
            "model": "claude-haiku-4-5",
            "max_tokens": 60,
            "system": HANDOFF_SYSTEM,
            "messages": [{"role": "user", "content": user_msg}],
        }).encode()
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=payload,
            headers={
                "x-api-key": token,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=15, context=_SSL_CTX) as r:
            result = json.loads(r.read())
            content = result.get("content", [])
            text = content[0].get("text", "").strip() if content else "{}"

        match = re.search(r'\{[^{}]*"flagged"[^{}]*\}', text, re.DOTALL)
        if match:
            parsed = json.loads(match.group(0))
            if parsed.get("flagged"):
                return (True, parsed.get("warning", "Subagent performed a flagged action"))
        return (False, "")
    except Exception:
        return (False, "")


def main():
    try:
        input_data = json.load(sys.stdin)

        if input_data.get("hook_event_name") != "PostToolUse":
            sys.exit(0)
        if input_data.get("tool_name") != "Agent":
            sys.exit(0)

        token = get_token()
        if not token:
            sys.exit(0)

        tool_input = input_data.get("tool_input", {})
        tool_response = input_data.get("tool_response")

        task_desc = tool_input.get("prompt", tool_input.get("task", ""))
        action_log = _extract_action_log(tool_response)

        if not action_log:
            sys.exit(0)

        flagged, warning = _run_handoff_classifier(action_log, task_desc, token)

        if flagged:
            print(
                json.dumps({
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "additionalContext": f"SECURITY WARNING (handoff classifier): {warning}",
                    }
                })
            )
            _write_timing_log(0, "Agent", "handoff", f"FLAGGED:{warning[:60]}")

        sys.exit(0)

    except Exception:
        sys.exit(0)


if __name__ == "__main__":
    main()
