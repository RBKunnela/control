"""The two refusals of input the verifier cannot judge."""

from __future__ import annotations


class Refused(Exception):  # noqa: N818
    """Input the verifier does not judge; the command exits 2 and prints no report."""


class InputError(Refused):
    """Input that breaks a rule of its format or of the verifier."""


class BoundError(Refused):
    """Input past one of the bounds the verifier reads within."""
