"""A verifier of the trail against signed checkpoints, written from the specification."""

from ._anchor import Anchor, AnchoredPlane, AnchorResult, AnchorVerdict, read_anchor
from ._checkpoint import Envelope
from ._cli import Bounds, main, run
from ._errors import BoundError, InputError, Refused
from ._exports import CheckpointExport, EvidenceExport, read_checkpoint_export, read_evidence_export
from ._report import Fault, Input, Key, Limits, PlaneReport, Report, RequestReport, Verdict
from ._verify import verify

__all__ = [
    "Anchor",
    "AnchorResult",
    "AnchorVerdict",
    "AnchoredPlane",
    "BoundError",
    "Bounds",
    "CheckpointExport",
    "Envelope",
    "EvidenceExport",
    "Fault",
    "Input",
    "InputError",
    "Key",
    "Limits",
    "PlaneReport",
    "Refused",
    "Report",
    "RequestReport",
    "Verdict",
    "main",
    "read_anchor",
    "read_checkpoint_export",
    "read_evidence_export",
    "run",
    "verify",
]
