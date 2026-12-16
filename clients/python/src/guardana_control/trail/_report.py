"""What the verifier is given and what it reports."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Final

from ._anchor import Anchor, AnchorResult
from ._checkpoint import Envelope
from ._exports import EvidenceExport
from ._line import Timestamp

MAX_EXPORTS: Final = 10_000
MAX_EVENTS: Final = 1_000_000
MAX_REQUESTS: Final = 100_000
MAX_CHECKPOINTS: Final = 100_000
MAX_SEALS: Final = 1_000_000
MAX_PLANES: Final = 64


@dataclass(frozen=True)
class Limits:
    """The totals the verifier reads within; a field left at 0 takes its constant."""

    exports: int = 0
    events: int = 0
    requests: int = 0
    checkpoints: int = 0
    seals: int = 0
    planes: int = 0

    def resolved(self) -> Limits:
        return Limits(
            exports=self.exports or MAX_EXPORTS,
            events=self.events or MAX_EVENTS,
            requests=self.requests or MAX_REQUESTS,
            checkpoints=self.checkpoints or MAX_CHECKPOINTS,
            seals=self.seals or MAX_SEALS,
            planes=self.planes or MAX_PLANES,
        )


@dataclass(frozen=True)
class Key:
    """A plane's public key and the key id its envelopes must name."""

    id: str
    public: bytes


@dataclass(frozen=True)
class Input:
    """Evidence exports in chain order, the checkpoint export's envelopes, the expected planes."""

    tenant: str
    project: str
    planes: Mapping[str, Key]
    exports: Sequence[EvidenceExport]
    checkpoints: Sequence[Envelope]
    head_pruned: bool = False
    limits: Limits = field(default_factory=Limits)
    anchor: Anchor | None = None


class Verdict(IntEnum):
    """A request's verdict; the zero value is unknown, which no exit takes as a pass."""

    UNKNOWN = 0
    VERIFIED = 1
    ALTERED = 2
    TRUNCATED = 3
    UNSEALED = 4
    PRUNED = 5
    FILTERED = 6

    def __str__(self) -> str:
        return self.name.lower()


MALFORMED: Final = "malformed"
UNEXPECTED_PLANE: Final = "unexpected_plane"
BAD_SIGNATURE: Final = "bad_signature"
OTHER_SCOPE: Final = "other_scope"
NO_CHECKPOINT: Final = "no_checkpoint"
REPLAY: Final = "replay"
FORK: Final = "fork"
OUT_OF_ORDER: Final = "out_of_order"
NO_START: Final = "no_start"
GAP: Final = "gap"
PREV_MISMATCH: Final = "prev_mismatch"


@dataclass(frozen=True)
class Fault:
    """A fault of the checkpoint chain: the plane it names, or none, and where it lies."""

    kind: str
    plane: str = ""
    index: int = 0
    first: int = 0
    last: int = 0


@dataclass(frozen=True)
class RequestReport:
    id: str
    verdict: Verdict
    sealed: int
    tail: int


@dataclass(frozen=True)
class PlaneReport:
    """An expected plane: its accepted checkpoints, the lowest and newest sequence, its faults."""

    id: str
    checkpoints: int
    lowest: int
    newest: int
    issued_at: Timestamp | None
    faults: int


@dataclass(frozen=True)
class Report:
    requests: tuple[RequestReport, ...]
    faults: tuple[Fault, ...]
    planes: tuple[PlaneReport, ...]
    events: int
    gaps: int
    duplicates: int
    anchored: bool = False
    anchor: tuple[AnchorResult, ...] = ()
