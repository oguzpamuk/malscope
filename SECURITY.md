# Security Policy

malscope parses hostile files by design, so bugs in it can be security bugs. Thank you for reporting them responsibly.

## Reporting a vulnerability in malscope

**Do not open a public issue.** Use GitHub's private reporting:
[Security → Report a vulnerability](https://github.com/oguzpamuk/malscope/security/advisories/new).

Please include:

- the malscope version (`malscope version`) and Python version,
- a **harmless** proof of concept (a generated file that triggers the bug — never a live malware sample),
- the impact you observed (crash, hang, memory exhaustion, detection evasion, data leaking to the AI payload, file written outside the temp directory, ...).

You can expect an acknowledgement within 7 days. Fixes are released as a patch version with credit to the reporter unless you prefer otherwise.

### In scope

- Anything that makes malscope execute or load code from a sample, or write outside its private temp directory
- Parser denial of service (unbounded time/memory, decompression bombs, recursion) that bypasses the configured limits
- **Detection evasion** that makes a malicious file look clean *silently* (e.g. entries skipped without `analysis_incomplete`)
- Secrets or sample content leaking into the AI request, logs or reports beyond what `docs/user/ai-and-privacy.md` documents
- Report injection (HTML/Markdown/terminal escape sequences)

### Out of scope

- Missing detections for a specific malware family (use the *Detection quality* issue template)
- Findings that require running malscope as root (it warns against this) or a modified configuration that disables limits

## Safe-use notes

malscope **never executes samples**: it only reads bytes, parses them in an isolated, network-less worker process with time and memory limits, and never extracts archives to disk. It is still a tool that handles malware, so:

- run it as an unprivileged user (not root), ideally on an analysis VM for targeted/unknown samples;
- keep samples in password-protected archives (`infected`) and out of folders that your OS previews or indexes;
- use `--tlp red` or `--no-ai` for sensitive cases — no data then leaves the machine;
- store API keys with `malscope auth login` (OS keychain, or a `0600` file) or environment variables — never in the config file, a script or the repository. `scripts/install-hooks.sh` enables a git hook that blocks commits and pushes containing keys, credentials files or executables. If a key leaks, revoke it at the provider.

The threat model and the controls behind these guarantees are in [`docs/design/04_SECURITY.md`](docs/design/04_SECURITY.md); the latest review is in [`docs/review/SECURITY_FIX_REPORT.md`](docs/review/SECURITY_FIX_REPORT.md).

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |
