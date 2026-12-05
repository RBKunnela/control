"""Each request judged: its line checks, its seal walks, what is missing and its verdict."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field

from ._checkpoint import Seal
from ._errors import BoundError
from ._line import ACTION_PROPOSED, Line
from ._report import Verdict


@dataclass(frozen=True)
class SealRef:
    """A seal of an accepted checkpoint, with its plane and the checkpoint's sequence."""

    plane: str
    sequence: int
    seal: Seal


@dataclass(frozen=True)
class Trail:
    lines: Mapping[str, Line]
    first_segment: Collection[str]
    seals: list[SealRef]
    pruned: bool
    request_filter: frozenset[str] | None
    partial: bool
    requests_limit: int


@dataclass(frozen=True)
class Judged:
    id: str
    verdict: Verdict
    sealed: int
    tail: int


@dataclass
class _Chain:
    start: str
    seals: list[SealRef]
    placed: dict[int, str] = field(default_factory=dict)
    held: list[int] = field(default_factory=list)
    walked: bool = False
    walk_stop: int = 0


class _Request:
    def __init__(self, rid: str, trail: Trail, mine: list[Line], seals: list[SealRef]) -> None:
        self.id = rid
        self.trail = trail
        self.lines = mine
        self.altered = False
        self.missing = False
        self.pruned = False
        self.covered: set[str] = set()
        self.heads: set[str] = set()
        starts = sorted({s.seal.chain_start_digest for s in seals}, key=str.encode)
        self.chains = [
            _Chain(start, [s for s in seals if s.seal.chain_start_digest == start])
            for start in starts
        ]
        for chain in self.chains:
            chain.seals.sort(key=lambda s: (-s.seal.event_count, s.seal.last_line_digest.encode()))

    def present(self, d: str) -> bool:
        return d in self.trail.lines

    def check_lines(self) -> None:
        lines = self.trail.lines
        by_id: dict[str, set[str]] = {}
        by_link: dict[str, int] = {}
        for line in self.lines:
            by_id.setdefault(line.event_id, set()).add(line.digest)
            if line.link:
                by_link[line.link] = by_link.get(line.link, 0) + 1
        if any(len(ds) > 1 for ds in by_id.values()) or any(n > 1 for n in by_link.values()):
            self.altered = True
        for line in self.lines:
            named = by_id.get(line.prev_event_id) if line.prev_event_id else None
            if named:
                before = lines[next(iter(named))]
                if (line.link and line.link != before.digest) or (not line.link and before.link):
                    self.altered = True
            if line.link:
                target = lines.get(line.link)
                if target is None:
                    self.heads.add(line.digest)
                elif target.request_id != self.id:
                    self.altered = True

    def walk(self) -> None:
        for chain in self.chains:
            if not self.present(chain.start) and not any(
                self.present(s.seal.last_line_digest) for s in chain.seals
            ):
                continue
            for ref in chain.seals:
                count, last = ref.seal.event_count, ref.seal.last_line_digest
                if count in chain.placed:
                    if chain.placed[count] != last:
                        self.altered = True
                elif self.present(last):
                    self._back(chain, last, count)
                elif not self.present(chain.start):
                    chain.held.append(count)
                elif chain.walked:
                    if count > chain.walk_stop:
                        self.missing = True
                else:
                    self._forward(chain, count)

    def _back(self, chain: _Chain, last: str, count: int) -> None:
        current, position, steps = last, count, 0
        while True:
            if position in chain.placed:
                if chain.placed[position] != current:
                    self.altered = True
                return
            line = self.trail.lines[current]
            steps += 1
            if line.request_id != self.id or steps > len(self.lines):
                self.altered = True
                return
            chain.placed[position] = current
            self.covered.add(current)
            if not line.link:
                if position != 1 or line.kind != ACTION_PROPOSED or current != chain.start:
                    self.altered = True
                return
            if position == 1:
                self.altered = True
                return
            if not self.present(line.link):
                return
            current, position = line.link, position - 1

    def _forward(self, chain: _Chain, count: int) -> None:
        chain.walked = True
        lines = self.trail.lines
        start = lines[chain.start]
        if start.request_id != self.id or start.kind != ACTION_PROPOSED or start.link:
            self.altered = True
            return
        current, position = chain.start, 1
        while True:
            if not self._place(chain, position, current):
                return
            chain.walk_stop = position
            if position == count:
                self.altered = True
                return
            children = [line for line in self.lines if line.link == current]
            if len(children) > 1:
                self.altered = True
                return
            if not children:
                event_id = lines[current].event_id
                if any(line.prev_event_id == event_id for line in self.lines):
                    self.altered = True
                else:
                    self.missing = True
                return
            current, position = children[0].digest, position + 1

    def _place(self, chain: _Chain, position: int, current: str) -> bool:
        if chain.placed.get(position, current) != current:
            self.altered = True
            return False
        chain.placed[position] = current
        self.covered.add(current)
        return True

    def lowest_placed(self) -> list[tuple[_Chain, int]]:
        return [(c, min(c.placed)) for c in self.chains if c.placed]

    def classify(self, c_min: Mapping[str, int]) -> None:
        def below(ref: SealRef) -> bool:
            return ref.plane in c_min and ref.sequence < c_min[ref.plane]

        bounds: set[str] = set()
        for chain in self.chains:
            if not chain.placed:
                if self.trail.pruned and all(below(s) for s in chain.seals) and not self._orphan():
                    self.pruned = True
                else:
                    self.missing = True
                continue
            if self.present(chain.start):
                continue
            low = min(chain.placed)
            bounds.add(chain.placed[low])
            if any(count > low for count in chain.held):
                self.missing = True
            if low == 1:
                continue
            if self._prefix_pruned(chain, low, c_min):
                self.pruned = True
            else:
                self.missing = True
        if any(head not in bounds for head in self.heads):
            self.missing = True

    def _prefix_pruned(self, chain: _Chain, low: int, c_min: Mapping[str, int]) -> bool:
        if not self.trail.pruned or chain.placed[low] not in self.trail.first_segment:
            return False
        if not all(
            ref.plane in c_min and ref.sequence < c_min[ref.plane]
            for ref in chain.seals
            if ref.seal.event_count < low
        ):
            return False
        lowest: dict[str, int] = {}
        for ref in chain.seals:
            if ref.seal.event_count >= low - 1:
                lowest[ref.plane] = min(lowest.get(ref.plane, ref.sequence), ref.sequence)
        return all(plane in c_min and seq <= c_min[plane] for plane, seq in lowest.items())

    def _orphan(self) -> bool:
        """Whether a present line does not lead back through this request's lines to a start."""
        lines = self.trail.lines
        for line in self.lines:
            seen = {line.digest}
            current = line
            while current.link:
                after = lines.get(current.link)
                if after is None or after.request_id != self.id or after.digest in seen:
                    return True
                seen.add(after.digest)
                current = after
            if current.kind != ACTION_PROPOSED:
                return True
        return False

    def verdict(self) -> Verdict:
        explained = self.trail.partial or (
            self.trail.request_filter is not None and self.id not in self.trail.request_filter
        )
        if self.altered:
            return Verdict.ALTERED
        if self.missing and not explained:
            return Verdict.TRUNCATED
        if len(self.lines) > len(self.covered):
            return Verdict.UNSEALED
        if explained and (self.missing or self.pruned):
            return Verdict.FILTERED
        if self.pruned:
            return Verdict.PRUNED
        return Verdict.VERIFIED


def judge(trail: Trail) -> list[Judged]:
    """Every request a present line or an accepted seal names, sorted by id."""
    by_request: dict[str, list[Line]] = {}
    for line in trail.lines.values():
        by_request.setdefault(line.request_id, []).append(line)
    seals: dict[str, list[SealRef]] = {}
    for ref in trail.seals:
        seals.setdefault(ref.seal.request_id, []).append(ref)
    ids = sorted(by_request.keys() | seals.keys(), key=str.encode)
    if len(ids) > trail.requests_limit:
        raise BoundError(f"more than {trail.requests_limit} requests")
    requests = [_Request(r, trail, by_request.get(r, []), seals.get(r, [])) for r in ids]
    c_min: dict[str, int] = {}
    for request in requests:
        request.check_lines()
        request.walk()
        for chain, low in request.lowest_placed():
            for ref in chain.seals:
                if ref.seal.event_count >= low:
                    c_min[ref.plane] = min(c_min.get(ref.plane, ref.sequence), ref.sequence)
    out = []
    for request in requests:
        request.classify(c_min)
        out.append(
            Judged(
                request.id,
                request.verdict(),
                len(request.covered),
                len(request.lines) - len(request.covered),
            )
        )
    return out
