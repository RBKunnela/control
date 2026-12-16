"""The checkpoint anchor's reader, each refusal at the input that triggers it."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from pathlib import Path

from guardana_control.trail import InputError, Key, read_anchor
from guardana_control.trail._anchor import (
    ANCHOR_FORMAT,
    MAX_ANCHOR_ENVELOPES,
    MAX_ANCHOR_PLANES,
    Anchor,
    AnchoredPlane,
    check_anchor,
    gone,
)
from guardana_control.trail._checkpoint import key_id, parse_public

SET = Path(__file__).resolve().parents[3] / "testdata" / "trail-verify"


def _envelope() -> str:
    """One envelope line of the shared set, as its anchor holds it."""
    raw = (SET / "anchor-at-the-newest" / "anchor.json").read_text(encoding="utf-8")
    return json.dumps(json.loads(raw)["planes"][0]["envelopes"][0], separators=(",", ":"))


def _plane(members: str, plane: str = "plane-a") -> str:
    return f'{{"plane_id":"{plane}","tenant_id":"acme","project_id":"orders",{members}}}'


def _doc(planes: str, version: str = "1.0") -> bytes:
    return f'{{"format":"{ANCHOR_FORMAT}","version":"{version}","planes":[{planes}]}}'.encode()


class Anchors(unittest.TestCase):
    def setUp(self) -> None:
        self.line = _envelope()
        self.good = _plane(f'"sequence":1,"envelopes":[{self.line}]')

    def test_the_sets_anchors_read_and_a_prune_mark_is_kept(self) -> None:
        anchor = read_anchor((SET / "anchor-fork" / "anchor.json").read_bytes())
        self.assertEqual(
            [(p.plane, p.sequence, len(p.envelopes)) for p in anchor.planes], [("plane-a", 2, 2)]
        )
        marked = read_anchor(
            _doc(_plane(f'"sequence":4,"envelopes":[{self.line}],"pruned_through":3'))
        )
        self.assertEqual(
            (
                marked.planes[0].pruned_through,
                read_anchor(_doc(self.good)).planes[0].pruned_through,
            ),
            (3, None),
        )

    def test_members_in_another_order_and_white_space_read(self) -> None:
        raw = f'{{ "planes" : [{self.good}] , "version":"1.0",\n"format":"{ANCHOR_FORMAT}"}}\n\t '
        self.assertEqual(len(read_anchor(raw.encode()).planes), 1)

    def test_each_bound_at_its_value_reads_and_one_past_is_refused(self) -> None:
        def planes(n: int) -> str:
            return ",".join(self.good.replace('"plane-a"', f'"plane-{i:03d}"', 1) for i in range(n))

        def envelopes(n: int) -> bytes:
            return _doc(_plane('"sequence":1,"envelopes":[' + ",".join([self.line] * n) + "]"))

        read_anchor(_doc(planes(MAX_ANCHOR_PLANES)))
        read_anchor(envelopes(MAX_ANCHOR_ENVELOPES))
        padded = _doc(self.good) + b" " * ((4 << 20) - len(_doc(self.good)))
        read_anchor(padded)
        for raw in (
            _doc(planes(MAX_ANCHOR_PLANES + 1)),
            envelopes(MAX_ANCHOR_ENVELOPES + 1),
            padded + b" ",
        ):
            with self.assertRaises(InputError):
                read_anchor(raw)

    def test_each_departure_is_refused(self) -> None:
        good, line = self.good, self.line
        valid = _doc(good).decode()
        for name, raw in {
            "another major": _doc(good, "2.0"),
            "a newer minor": _doc(good, "1.1"),
            "no minor": _doc(good, "1"),
            "a leading zero": _doc(good, "01.0"),
            "another format": valid.replace(ANCHOR_FORMAT, "x").encode(),
            "an unknown member": valid.replace('{"format"', '{"note":"x","format"', 1).encode(),
            "an unknown plane member": _doc(_plane(f'"sequence":1,"envelopes":[{line}],"note":1')),
            "a null member": valid.replace('"version":"1.0"', '"version":null').encode(),
            "a member twice": valid.replace('{"format"', '{"version":"1.0","format"', 1).encode(),
            "no planes": _doc(""),
            "planes out of order": _doc(good.replace("plane-a", "plane-b", 1) + "," + good),
            "a plane twice": _doc(good + "," + good),
            "no sequence": _doc(_plane(f'"envelopes":[{line}]')),
            "sequence 0": _doc(_plane(f'"sequence":0,"envelopes":[{line}]')),
            "sequence as a string": _doc(_plane(f'"sequence":"1","envelopes":[{line}]')),
            "a negative prune mark": _doc(
                _plane(f'"sequence":1,"envelopes":[{line}],"pruned_through":-1')
            ),
            "no envelope": _doc(_plane('"sequence":1,"envelopes":[]')),
            "not an envelope": _doc(_plane('"sequence":1,"envelopes":[{"payloadType":"x"}]')),
            "not an identifier": valid.replace(
                '"plane_id":"plane-a"', '"plane_id":" plane-a"'
            ).encode(),
            "bytes after": _doc(good) + b"x",
        }.items():
            with self.subTest(name), self.assertRaises(InputError):
                read_anchor(raw)
        for version, named in (("2.0", "version 2.0: major 2"), ("1.1", "version 1.1: a minor")):
            with self.assertRaisesRegex(InputError, named):
                read_anchor(_doc(good, version))


class Checks(unittest.TestCase):
    """What check_anchor refuses of an anchor no reader hands it."""

    def setUp(self) -> None:
        public = parse_public((SET / "keys" / "plane-a.pub").read_text(encoding="ascii"))
        self.keys = {"plane-a": Key(key_id(public), public)}
        self.plane = read_anchor(
            (SET / "anchor-at-the-newest" / "anchor.json").read_bytes()
        ).planes[0]

    def test_the_sets_plane_passes(self) -> None:
        self.assertEqual(
            len(check_anchor(Anchor((self.plane,)), "acme", "orders", self.keys)["plane-a"]), 1
        )

    def test_a_plane_twice_and_another_payload_type_are_refused(self) -> None:
        typed = replace(self.plane.envelopes[0], payload_type="application/vnd.other+json")
        for anchor in (
            Anchor((self.plane, self.plane)),
            Anchor((replace(self.plane, envelopes=(typed,)),)),
            Anchor((replace(self.plane, envelopes=()),)),
        ):
            with self.subTest(anchor=anchor), self.assertRaises(InputError):
                check_anchor(anchor, "acme", "orders", self.keys)


if __name__ == "__main__":
    unittest.main()


class Gone(unittest.TestCase):
    """What the anchor's log held, past its mark through the anchored one, below the lowest."""

    def test_each_range(self) -> None:
        def plane(sequence: int, mark: int | None) -> AnchoredPlane:
            return AnchoredPlane("plane-a", "acme", "orders", sequence, (), mark)

        for sequence, mark, lowest, want in (
            (3, None, 3, (1, 2)),
            (3, 1, 3, (2, 2)),
            (3, 2, 3, (0, 0)),
            (1, None, 3, (1, 1)),
            (2, None, 3, (1, 2)),
            (3, None, 1, (0, 0)),
            (2, 2, 3, (0, 0)),
            (2, 1, 3, (2, 2)),
            (3, 2**64 - 1, 3, (0, 0)),
        ):
            with self.subTest(sequence=sequence, mark=mark, lowest=lowest):
                self.assertEqual(gone(plane(sequence, mark), lowest), want)
