import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from bitcoin_lab.encoding import hash160
from bitcoin_lab.transaction import parse_transaction_hex, serialize_transaction
from bitcoin_lab.verification import bip143_sighash, legacy_sighash, verify_input


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.derive_private_key(7, ec.SECP256K1())
        self.public_key = self.key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
        )
        self.out_script = "0014" + "44" * 20

    def _base_tx(self):
        return {
            "version": 2,
            "segwit": False,
            "inputs": [{
                "previous_txid": "11" * 32,
                "previous_vout": 0,
                "script_sig": "",
                "sequence": 0xFFFFFFFD,
                "witness": [],
            }],
            "outputs": [{"value_sats": 49_000, "script_pubkey": self.out_script}],
            "locktime": 0,
        }

    def _sign(self, digest):
        return self.key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))) + b"\x01"

    def test_verifies_and_rejects_p2wpkh_signature(self):
        tx = self._base_tx()
        prevout = {"value_sats": 50_000, "script_pubkey": (b"\x00\x14" + hash160(self.public_key)).hex()}
        signature = self._sign(bip143_sighash(tx, 0, prevout))
        tx["segwit"] = True
        tx["inputs"][0]["witness"] = [signature.hex(), self.public_key.hex()]
        parsed = parse_transaction_hex(serialize_transaction(tx).hex())["summary"]
        self.assertEqual(verify_input(parsed, 0, prevout)["status"], "valid")
        bad = bytearray(signature)
        bad[-2] ^= 1
        parsed["inputs"][0]["witness"][0] = bytes(bad).hex()
        self.assertEqual(verify_input(parsed, 0, prevout)["status"], "invalid")

    def test_verifies_p2pkh_signature(self):
        tx = self._base_tx()
        prevout = {
            "value_sats": 50_000,
            "script_pubkey": (b"\x76\xa9\x14" + hash160(self.public_key) + b"\x88\xac").hex(),
        }
        signature = self._sign(legacy_sighash(tx, 0, prevout))
        tx["inputs"][0]["script_sig"] = (
            bytes([len(signature)]) + signature + bytes([len(self.public_key)]) + self.public_key
        ).hex()
        parsed = parse_transaction_hex(serialize_transaction(tx).hex())["summary"]
        self.assertEqual(verify_input(parsed, 0, prevout)["status"], "valid")


if __name__ == "__main__":
    unittest.main()
