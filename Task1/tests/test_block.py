import unittest
from pathlib import Path

from bitcoin_lab.block import calculate_merkle_root, parse_block_hex


FIXTURE = Path(__file__).parents[1] / "fixtures" / "testnet4_genesis.hex"


class BlockTests(unittest.TestCase):
    def test_parses_and_validates_testnet4_genesis(self):
        report = parse_block_hex(FIXTURE.read_text())
        block = report["summary"]
        self.assertEqual(
            block["block_hash"],
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
        )
        self.assertEqual(block["transaction_count"], 1)
        self.assertTrue(block["transactions"][0]["coinbase"])
        self.assertTrue(block["validations"]["merkle_root"]["valid"])
        self.assertTrue(block["validations"]["proof_of_work"]["valid"])

    def test_merkle_duplicates_odd_final_node(self):
        ids = [f"{value:064x}" for value in range(3)]
        self.assertEqual(calculate_merkle_root(ids), calculate_merkle_root(ids + [ids[-1]]))


if __name__ == "__main__":
    unittest.main()
