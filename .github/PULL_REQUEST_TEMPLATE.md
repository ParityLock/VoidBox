## Summary

Describe the changes in this pull request and link any related issue.

## Type of Change

- [ ] Bug fix
- [ ] New feature or monitor
- [ ] New heuristic rule
- [ ] Documentation / CI improvement

## Verification Checklist

- [ ] `python -m unittest discover -s tests -v` passes
- [ ] `ruff check voidbox tests main.py build_exe.py` passes
- [ ] No hardcoded personal paths, certificates, or local `.wsb` files committed
- [ ] No graphic emojis added to UI labels or telemetry reports
- [ ] Tests do not modify real host registry keys or firewall profiles
