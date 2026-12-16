"""The refusal between a client and a plane of different versions of the API."""

from __future__ import annotations

import contextlib
import unittest
from collections.abc import Iterator
from unittest import mock

from guardana_control.enforce import CallRefused, Client, Result, Status, _ops, _schema, _wire
from tests import harness
from tests.test_vectors import load_vectors

OLDER = "v1alpha1"
OLDER_ERROR = _wire.ERROR.replace(".enforce.v1.", f".enforce.{OLDER}.")
OLDER_CODE = OLDER_ERROR.replace(".Error", ".ErrorCode")
OLDER_ENDING = OLDER_ERROR.replace(".Error", ".Ending")

# The Error body as the clients of the v1alpha1 API were built to read it,
# written out rather than taken from the generated table, so that a change
# there cannot carry this copy along with it.
OLDER_MESSAGES = {
    OLDER_ERROR: {
        "code": ("enum", "one", OLDER_CODE),
        "message": ("string", "one", ""),
        "ending": ("enum", "one", OLDER_ENDING),
    }
}
OLDER_ENUMS = {
    OLDER_CODE: {
        "ERROR_CODE_UNSPECIFIED": 0,
        "ERROR_CODE_UNAUTHENTICATED": 1,
        "ERROR_CODE_MALFORMED": 2,
        "ERROR_CODE_UNSUPPORTED_VERSION": 3,
        "ERROR_CODE_HANDLE_UNKNOWN": 4,
        "ERROR_CODE_HANDLE_SPENT": 5,
        "ERROR_CODE_DUPLICATE_REQUEST": 6,
        "ERROR_CODE_UNAVAILABLE": 7,
    },
    OLDER_ENDING: {
        "ENDING_UNSPECIFIED": 0,
        "ENDING_RECORDED": 1,
        "ENDING_RECORD_FAILED": 2,
        "ENDING_UNRECORDED": 3,
        "ENDING_ABANDONED": 4,
    },
}

ARGUMENTS = b'{"amount":10,"to":"acct-7"}'


@contextlib.contextmanager
def older_client() -> Iterator[None]:
    """This client as one built for v1alpha1: its paths, and its Error schema alone."""
    with (
        mock.patch.dict(_schema.MESSAGES, OLDER_MESSAGES),
        mock.patch.dict(_schema.ENUMS, OLDER_ENUMS),
        mock.patch.object(_wire, "ERROR", OLDER_ERROR),
        mock.patch.object(_ops, "CONTRACT", OLDER),
    ):
        yield


def vector_body(test: unittest.TestCase, vector_id: str) -> bytes:
    (vector,) = [v for v in load_vectors() if v.id == vector_id]
    test.assertEqual(vector.status, 404)
    return vector.body


class Versions(unittest.TestCase):
    def test_the_v1_error_is_the_v1alpha1_one(self) -> None:
        now = _schema.MESSAGES[_wire.ERROR]
        self.assertEqual(
            {name: (kind, shape) for name, (kind, shape, _) in now.items()},
            {name: (kind, shape) for name, (kind, shape, _) in OLDER_MESSAGES[OLDER_ERROR].items()},
        )
        self.assertEqual(_schema.ENUMS[now["code"][2]], OLDER_ENUMS[OLDER_CODE])
        self.assertEqual(_schema.ENUMS[now["ending"][2]], OLDER_ENUMS[OLDER_ENDING])

    def test_the_v1alpha1_schema_reads_the_refusal_of_its_paths(self) -> None:
        with older_client():
            error = _wire.read(OLDER_ERROR, vector_body(self, "admit-refusal-older-version-path"))
        self.assertEqual(error.get("code"), "ERROR_CODE_UNSUPPORTED_VERSION")
        self.assertEqual(
            error.get("message"), "this receiver serves /enforce/v1/admit, complete and abort"
        )

    def test_the_v1alpha1_schema_refuses_what_it_does_not_declare(self) -> None:
        for body in (
            b'{"code":"ERROR_CODE_UNSUPPORTED_VERSION","message":"m","detail":"x"}',
            b'{"code":"ERROR_CODE_NEWER","message":"m"}',
            b'{"code":"ERROR_CODE_UNSUPPORTED_VERSION","message":7}',
            b'{"code":"ERROR_CODE_UNSUPPORTED_VERSION"',
        ):
            with self.subTest(body=body), older_client(), self.assertRaises(_wire.WireError):
                _wire.read(OLDER_ERROR, body)

    def call(self, path: str, body: bytes) -> tuple[CallRefused, list[bytes], int]:
        receiver = harness.Receiver([harness.Scripted(path, 404, body)])
        self.addCleanup(receiver.close)
        ran: list[bytes] = []

        def tool(authorized: bytes) -> Result:
            ran.append(authorized)
            return Result(Status.SUCCESS)

        with self.assertRaises(CallRefused) as refused:
            Client(receiver.socket, "run-token-1", 5.0).call("refund", ARGUMENTS, tool)
        return refused.exception, ran, len(receiver.requests())

    def test_a_v1alpha1_client_refused_by_a_v1_plane_runs_nothing(self) -> None:
        body = vector_body(self, "admit-refusal-older-version-path")
        with older_client():
            refused, ran, sent = self.call("/enforce/v1alpha1/admit", body)
        self.assertEqual((refused.status, refused.code), (404, "ERROR_CODE_UNSUPPORTED_VERSION"))
        self.assertEqual((ran, sent), ([], 1))

    def test_a_plane_that_serves_another_version_fails_the_call_and_is_named(self) -> None:
        refused, ran, sent = self.call(
            "/enforce/v1/admit", vector_body(self, "admit-refusal-older-plane")
        )
        self.assertEqual((refused.status, refused.code), (404, "ERROR_CODE_UNSUPPORTED_VERSION"))
        self.assertEqual((ran, sent), ([], 1))
        self.assertIn("the plane does not serve /enforce/v1/: it is older", str(refused))
        self.assertEqual(
            refused.message, "this receiver serves /enforce/v1alpha1/admit, complete and abort"
        )

    def test_only_an_unsupported_version_names_the_version(self) -> None:
        refused, _, _ = self.call(
            "/enforce/v1/admit", b'{"code":"ERROR_CODE_DUPLICATE_REQUEST","message":"m"}'
        )
        self.assertEqual(refused.code, "ERROR_CODE_DUPLICATE_REQUEST")
        self.assertNotIn("/enforce/", str(refused))
