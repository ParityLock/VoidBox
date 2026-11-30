# Contributing to VoidBox

Thanks for considering contributing to VoidBox. Pull requests for new heuristic rules, monitor improvements, UI polish, and bug fixes are welcome.

## Development Setup

```powershell
git clone https://github.com/ParityLock/VoidBox.git
cd VoidBox
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Running Tests and Checks

Run the unit and integration test suite:

```powershell
python -m unittest discover -s tests -v
```

Run the linter:

```powershell
ruff check voidbox tests main.py build_exe.py
```

Run the offscreen UI geometry check:

```powershell
python tests/ui_geometry_check.py --scales 1.0
```

## Adding a New Heuristic Rule

### Option A: Community JSON/YAML Rule (No Python Required)

Add a rule entry directly to `rules/community_rules.json` (or drop a new `.json` / `.yaml` file into `rules/`):

```json
{
  "rule_id": "COMM_EXAMPLE_RULE",
  "title": "Descriptive Rule Title",
  "verdict_tier": "DANGEROUS",
  "score_delta": 50,
  "mitre_id": "T1059.001",
  "mitre_tactic": "Execution",
  "description": "What malicious behavior this pattern detects.",
  "example": "Example command or artifact.",
  "categories": ["PROCESS", "ETW", "MEMORY"],
  "pattern": "\\bexample_regex\\b"
}
```

### Option B: Built-in Stateful Python Rule

1. Open `voidbox/core/heuristics.py`.
2. Add a `HeuristicRule` entry to `RULES_CATALOG` with:
   - Unique `rule_id` (`GOOD_*`, `SUSP_*`, or `DANG_*`)
   - Clear `title`, `verdict_tier`, `score_delta`, `mitre_id`, `mitre_tactic`, `description`, and concrete `example`
3. Wire detection logic into the appropriate `_eval_*_locked` method or `evaluate_metadata`.
4. Add a unit test in `tests/test_voidbox.py` covering both a positive trigger and a benign non-trigger case.

## Code Style & Constraints

- **Python 3.10+** with type hints (`from __future__ import annotations`).
- **Keep dependencies minimal**: VoidBox relies only on the Python standard library (`ctypes`, `winreg`), `psutil`, and `PyQt5` so standalone builds stay lean and portable inside Windows Sandbox.
- **No `pywin32` or `watchdog` dependencies**: All low-level Windows APIs live in `voidbox/core/win32_native.py` with explicit 64-bit safe `.argtypes` and `.restype`.
- **Plain ASCII badges in UI/logs**: Use `[GOOD]`, `[SUSPICIOUS]`, `[DANGEROUS]`, `[KILLED]`, `[BLOCKED]` rather than graphic emojis so terminal logs and AI reports remain clean across fonts and encodings.
- **Never touch real host registry keys or firewall profiles in tests**: Use synthetic events or `unittest.mock`.
