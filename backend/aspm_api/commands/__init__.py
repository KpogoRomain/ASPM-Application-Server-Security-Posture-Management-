"""Command registry (CONTRACTS-001 section 9): an allowlist of typed commands run as background runs.

No shell, no free text. Each run is a fresh `python -m aspm ...` process with a fixed argument list, a
filtered environment, a timeout, an output limit and redaction. Scans never go through here.
"""
