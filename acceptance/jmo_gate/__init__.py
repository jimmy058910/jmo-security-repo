"""The acceptance gate. It imports nothing from the repository it judges."""

from pathlib import Path

# The folder this copy of the gate lives in, exported or checked out.
ACCEPTANCE = Path(__file__).resolve().parent.parent


class GateFault(Exception):
    """The gate could not do its job (exit 2). It says nothing about JMo."""
