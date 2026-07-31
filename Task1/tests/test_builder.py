import unittest

from bitcoin_lab.builder import build_p2wpkh_payment
from bitcoin_lab.errors import BitcoinLabError
from bitcoin_lab.transaction import parse_transaction_hex


ADDRESS = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"


class BuilderTests(unittest.TestCase):
    def test_builds_payment_and_change(self):
        raw, _ = build_p2wpkh_payment(
            {"txid": "11" * 32, "vout": 2, "value_sats": 100_000},
            ADDRESS,
            40_000,
            ADDRESS,
            1_000,
            "regtest",
        )
        tx = parse_transaction_hex(raw)["summary"]
        self.assertEqual([out["value_sats"] for out in tx["outputs"]], [40_000, 59_000])
        self.assertEqual(tx["inputs"][0]["sequence"], 0xFFFFFFFD)

    def test_rejects_insufficient_value_and_dust_change(self):
        utxo = {"txid": "11" * 32, "vout": 0, "value_sats": 1_000}
        with self.assertRaises(BitcoinLabError):
            build_p2wpkh_payment(utxo, ADDRESS, 900, ADDRESS, 200, "regtest")
        with self.assertRaises(BitcoinLabError):
            build_p2wpkh_payment(utxo, ADDRESS, 700, ADDRESS, 100, "regtest")


if __name__ == "__main__":
    unittest.main()
