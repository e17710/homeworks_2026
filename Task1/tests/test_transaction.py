import unittest

from bitcoin_lab.errors import ParseError
from bitcoin_lab.transaction import parse_transaction_hex, serialize_transaction


class TransactionTests(unittest.TestCase):
    def _transaction(self, segwit=False):
        return {
            "version": 2,
            "segwit": segwit,
            "inputs": [{
                "previous_txid": "11" * 32,
                "previous_vout": 1,
                "script_sig": "",
                "sequence": 0xFFFFFFFD,
                "witness": ["aa", "02" + "22" * 32] if segwit else [],
            }],
            "outputs": [{
                "value_sats": 50_000,
                "script_pubkey": "0014" + "33" * 20,
            }],
            "locktime": 0,
        }

    def test_round_trips_legacy_transaction(self):
        raw = serialize_transaction(self._transaction()).hex()
        parsed = parse_transaction_hex(raw)["summary"]
        self.assertFalse(parsed["segwit"])
        self.assertEqual(parsed["outputs"][0]["script_type"], "p2wpkh")
        self.assertEqual(parsed["raw"], raw)

    def test_round_trips_segwit_and_distinguishes_ids(self):
        raw = serialize_transaction(self._transaction(segwit=True)).hex()
        parsed = parse_transaction_hex(raw)["summary"]
        self.assertTrue(parsed["segwit"])
        self.assertEqual(parsed["inputs"][0]["witness"][0], "aa")
        self.assertNotEqual(parsed["txid"], parsed["wtxid"])

    def test_rejects_truncation_and_trailing_data(self):
        raw = serialize_transaction(self._transaction()).hex()
        with self.assertRaises(ParseError):
            parse_transaction_hex(raw[:-2])
        with self.assertRaises(ParseError):
            parse_transaction_hex(raw + "00")


if __name__ == "__main__":
    unittest.main()
