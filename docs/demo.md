# Demo Guide

## What This Demonstrates

Linux Hardening Audit demonstrates reviewing host-hardening snapshots without touching live systems.

## Five-Minute Demo

```bash
python -m pip install -e .
python -m unittest discover -s tests
python -m linux_hardening_audit examples/snapshot.json
```

## Recruiter Talking Points

- Shows Linux host security fundamentals.
- Flags root SSH login, password authentication, IP forwarding, and duplicate UID 0 accounts.
- Works well as an interview demo or classroom exercise.

## Interview Narrative

This project is intentionally small and safe. It shows that I can define a defensive security workflow, write explainable Python, include tests, document the usage path, and keep the project scoped to synthetic local data.
