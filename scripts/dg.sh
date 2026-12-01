#!/usr/bin/env bash
# DeepGuard demo CLI wrapper (see scripts/dg.py)
cd /opt/deepguard && PYTHONPATH=/opt/deepguard exec /opt/deepguard-venv/bin/python scripts/dg.py "$@" 2> >(grep -v -i "warn" >&2)
