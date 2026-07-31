import unittest

from bitcoin_lab.encoding import ByteReader, address_to_script, encode_varint
from bitcoin_lab.errors import ParseError


class EncodingTests(unittest.TestCase):
    def test_compact_size_boundaries_round_trip(self):
        for value in (0, 252, 253, 65535, 65536, 2**32, 2**64 - 1):
            raw = encode_varint(value)
            reader = ByteReader(raw)
            self.assertEqual(reader.read_varint("value"), value)
            self.assertEqual(reader.remaining(), 0)
            self.assertEqual(reader.trace[0]["hex"], raw.hex())

    def test_rejects_noncanonical_compact_size(self):
        with self.assertRaises(ParseError):
            ByteReader(bytes.fromhex("fdfc00")).read_varint("value")

    def test_decodes_regtest_bech32_address(self):
        address = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"
        self.assertEqual(address_to_script(address, "regtest"), b"\x00\x14" + b"\x00" * 20)
        with self.assertRaises(ValueError):
            address_to_script(address, "testnet4")


if __name__ == "__main__":
    unittest.main()
