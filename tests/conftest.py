"""Make the repository root importable during test collection.

The repository has a top-level ``__init__.py``, so pytest puts the *parent* of
the root package on ``sys.path`` rather than the root itself. ``server/cloud_audit_env.py``
imports ``models`` as a top-level module, which only resolves when the repo root
is on the path (that is how the app is started in production). Without this file
collection fails with ``ModuleNotFoundError: No module named 'models'``.
"""

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
