# auto-mode

Claude Code plugin that replicates the Auto Mode permission pipeline using a fast AI classifier.

Instead of prompting the user for every tool call, it:

1. **Tier 2** - Auto-approves read-only tools and safe in-project edits (no API call)
2. **Tier 3** - Hard-blocks dangerous patterns (force push to main, `rm -rf /`, etc.)
3. **Tier 4** - Runs a two-stage Claude Haiku classifier for ambiguous actions
4. **Tier 5** - Passes through to the normal user dialog on error or timeout

Also tracks consecutive denials per session and disables itself if the agent is misbehaving.

## Requirements

One of:
- `ANTHROPIC_API_KEY` environment variable (any Claude model)
- `CLAUDE_CODE_OAUTH_TOKEN` environment variable
- macOS keychain with Claude Code credentials (automatic if you use the desktop app)

## Installation

Add this repo as a marketplace in your Claude Code settings:

```json
{
  "extraKnownMarketplaces": [
    {
      "name": "nmwcode-auto-mode",
      "url": "https://raw.githubusercontent.com/nmwcode/auto-mode/main/.claude-plugin/marketplace.json"
    }
  ]
}
```

Then install the plugin:

```
/add-plugin auto-mode@nmwcode-auto-mode
```

## How it works

The plugin registers a `PreToolUse` hook that intercepts every tool call before execution.

- Read-only tools (`Read`, `Glob`, `Grep`, `WebSearch`, etc.) are always approved instantly
- Safe `Bash` commands and in-project writes are approved without an API call
- Hard-blocked patterns (destructive shell commands, writes to `.claude/settings`) are denied immediately
- Everything else goes to the two-stage Haiku classifier:
  - Stage 1: single-token fast filter (`y`/`n`)
  - Stage 2: chain-of-thought JSON decision (only when stage 1 flags the action)

The classifier receives user messages and tool calls from the transcript but NOT assistant reasoning - this prevents the agent from rationalizing its way past the classifier.

A `PostToolUse[Agent]` hook audits subagent completions.

## Timing

Typical latency (from benchmark):

| Tier | p50 |
|------|-----|
| Tier 2 (auto-approve) | ~34ms |
| Tier 4 (classifier) | ~1200ms |

## License

MIT
