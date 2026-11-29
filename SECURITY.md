# Security Policy

## Scope and Defensive Purpose

VoidBox is built strictly for **defensive security research, malware triage, incident response, and educational analysis**. Do not use VoidBox to develop, test, or distribute malicious software.

## Safe Malware Handling Guidelines

1. **Never detonate untrusted binaries on your host OS.** Always execute suspect executables, scripts, or `Win+R` ClickFix payloads inside an isolated disposable environment such as **Windows Sandbox** or a snapshotted virtual machine.
2. **Use Read-Only analyzer mounts.** The generated `Sandbox_Runner.wsb` mounts VoidBox as `ReadOnly=true` so malware inside the sandbox cannot tamper with the analyzer itself. Keep `C:\SandboxShare` strictly dedicated to sample staging and report output.
3. **Control outbound network traffic.** Enable **Block ALL Outbound on Start** or **Strict Sandbox Net Lockdown** (or set `<Networking>Disable</Networking>` in your `.wsb` config) when analyzing live C2 droppers or ransomware.
4. **Treat exported reports as untrusted input.** Memory strings, command lines, and URLs captured from malware may contain live phishing links, exploit strings, or prompt-injection payloads. Review exported Markdown/JSON reports carefully and never click raw URLs from telemetry.
5. **Note on `run_in_sandbox.bat`.** The sandbox helper adjusts Smart App Control / Defender settings *only* inside the disposable Windows Sandbox instance so unsigned samples and PyInstaller builds can execute for observation. Never run `run_in_sandbox.bat` directly on a production host.

## Reporting a Vulnerability

If you discover a security vulnerability in VoidBox itself (for example, a sandbox-escape helper issue, command injection in static parsers, or a self-protection bypass):

- **Do not open a public GitHub issue** with exploit details.
- Report the issue privately via **GitHub Security Advisories** ("Security" tab -> "Report a vulnerability").
- Include reproduction steps, affected version, Windows version, and impact assessment.

We aim to acknowledge vulnerability reports within 72 hours and coordinate a fix before public disclosure.
