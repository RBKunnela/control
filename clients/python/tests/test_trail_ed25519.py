"""Ed25519 verification: RFC 8032's vectors and Go's acceptance rules."""

from __future__ import annotations

import hashlib
import unittest

from guardana_control.trail import _ed25519
from tests.trail_build import public_of, scalar_of, sign


def _hex(*parts: str) -> bytes:
    return bytes.fromhex("".join(parts))


# RFC 8032 section 7.1: TEST 1, 2, 3 and 1024, as (secret key, public key,
# message, signature).
VECTORS = {
    "test 1": (
        _hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        _hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        _hex(
            "",
        ),
        _hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
    ),
    "test 2": (
        _hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
        _hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
        _hex(
            "72",
        ),
        _hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ),
    "test 3": (
        _hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
        _hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        _hex(
            "af82",
        ),
        _hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac",
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ),
    "test 1024": (
        _hex("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5"),
        _hex("278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e"),
        _hex(
            "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f5",
            "4e9f77b1e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37",
            "c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efc",
            "b8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b",
            "3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573c",
            "b116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204",
            "ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958",
            "d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24",
            "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c6",
            "5adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2",
            "cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a",
            "71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969b",
            "e3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9",
            "b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb",
            "038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f672451",
            "7b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08",
            "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e",
            "2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d",
            "5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0",
            "f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041",
            "e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa9",
            "33a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db2eaaa707b4c4185",
            "c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c",
            "15fc910840b94c00a0b9d0",
        ),
        _hex(
            "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350",
            "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
        ),
    ),
}

P = _ed25519.P
L = _ed25519.L
IDENTITY = (1).to_bytes(32, "little")
# The seven encodings, sign bit clear, of the points of order 1, 2, 4 and 8
# that a decoder reading y modulo p accepts.
SMALL_ORDER = (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
)


def _flip(data: bytes, bit: int) -> bytes:
    out = bytearray(data)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


class Vectors(unittest.TestCase):
    def test_each_rfc_8032_vector_verifies(self) -> None:
        for name, (_, public, message, signature) in VECTORS.items():
            with self.subTest(name):
                self.assertEqual(len(signature), 64)
                self.assertTrue(_ed25519.verify(public, message, signature))
        self.assertEqual(len(VECTORS["test 1024"][2]), 1023)

    def test_the_tests_signer_writes_each_vector(self) -> None:
        for name, (secret, public, message, signature) in VECTORS.items():
            with self.subTest(name):
                self.assertEqual(public_of(secret), public)
                self.assertEqual(sign(secret, message), signature)

    def test_a_flipped_bit_in_the_message_the_signature_or_the_key_fails(self) -> None:
        for name, (_, public, message, signature) in VECTORS.items():
            with self.subTest(name):
                changed = _flip(message, 0) if message else b"\x00"
                self.assertFalse(_ed25519.verify(public, changed, signature))
                for bit in (0, 255, 256, 300):
                    self.assertFalse(_ed25519.verify(public, message, _flip(signature, bit)))
                for bit in (0, 100, 254):
                    self.assertFalse(_ed25519.verify(_flip(public, bit), message, signature))


class GoRules(unittest.TestCase):
    """What Go's crypto/ed25519 accepts and refuses beyond the plain equation."""

    def test_s_at_or_above_the_group_order_is_refused(self) -> None:
        _, public, message, signature = VECTORS["test 2"]
        s = int.from_bytes(signature[32:], "little")
        # S + L gives the same point, so only the bound refuses it.
        above = signature[:32] + (s + L).to_bytes(32, "little")
        self.assertFalse(_ed25519.verify(public, message, above))
        self.assertFalse(
            _ed25519.verify(public, message, signature[:32] + L.to_bytes(32, "little"))
        )
        self.assertTrue(_ed25519.verify(public, message, signature))

    def test_a_key_that_does_not_decode_fails(self) -> None:
        y = next(y for y in range(2, 100) if _ed25519.decode(y.to_bytes(32, "little")) is None)
        key = y.to_bytes(32, "little")
        _, _, message, signature = VECTORS["test 1"]
        self.assertFalse(_ed25519.verify(key, message, signature))
        self.assertFalse(_ed25519.small_order(key))
        self.assertFalse(_ed25519.verify(b"\x01" * 31, message, signature))

    def test_r_is_compared_by_its_encoding(self) -> None:
        # Under the identity key, S = 0 gives the identity as R for every message.
        zero = bytes(32)
        self.assertTrue(_ed25519.verify(IDENTITY, b"m", IDENTITY + zero))
        negative_zero = IDENTITY[:31] + b"\x80"
        self.assertEqual(_ed25519.decode(negative_zero), _ed25519.decode(IDENTITY))
        self.assertFalse(_ed25519.verify(IDENTITY, b"m", negative_zero + zero))

    def test_a_non_canonical_key_is_read_modulo_p(self) -> None:
        identity_plus_p = (P + 1).to_bytes(32, "little")
        self.assertEqual(_ed25519.decode(identity_plus_p), _ed25519.decode(IDENTITY))
        self.assertTrue(_ed25519.verify(identity_plus_p, b"m", IDENTITY + bytes(32)))
        self.assertTrue(_ed25519.small_order(identity_plus_p))

    def test_the_equation_is_cofactorless(self) -> None:
        secret = VECTORS["test 3"][0]
        public = public_of(secret)
        a = scalar_of(secret)
        torsion = _ed25519.decode(bytes.fromhex(SMALL_ORDER[5]))
        if torsion is None:
            self.fail("an order-8 point does not decode")
        r = 12345
        big_r = _ed25519.encode(_ed25519.add(_ed25519.multiply(r, _ed25519.BASE), torsion))
        k = int.from_bytes(hashlib.sha512(big_r + public + b"m").digest(), "little") % L
        signature = big_r + ((r + k * a) % L).to_bytes(32, "little")
        # [8S]B = [8]R + [8k]A holds: only the cofactorless equation refuses it.
        s = int.from_bytes(signature[32:], "little")
        left = _ed25519.multiply(8 * s, _ed25519.BASE)
        point_a = _ed25519.decode(public)
        point_r = _ed25519.decode(big_r)
        if point_a is None or point_r is None:
            self.fail("the key or R does not decode")
        right = _ed25519.add(_ed25519.multiply(8, point_r), _ed25519.multiply(8 * k, point_a))
        self.assertEqual(_ed25519.encode(left), _ed25519.encode(right))
        self.assertFalse(_ed25519.verify(public, b"m", signature))

    def test_every_point_of_small_order_is_found(self) -> None:
        for spelled in SMALL_ORDER:
            key = bytes.fromhex(spelled)
            with self.subTest(spelled):
                self.assertTrue(_ed25519.small_order(key))
                self.assertTrue(_ed25519.small_order(key[:31] + bytes([key[31] | 0x80])))
        for _, public, _, _ in VECTORS.values():
            self.assertFalse(_ed25519.small_order(public))
