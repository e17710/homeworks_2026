import unittest

from bitcoin_lab.script import classify_script, disassemble


class ScriptTests(unittest.TestCase):
    def test_classifies_standard_scripts(self):
        self.assertEqual(classify_script(b"\x76\xa9\x14" + b"a" * 20 + b"\x88\xac"), "p2pkh")
        self.assertEqual(classify_script(b"\x00\x14" + b"b" * 20), "p2wpkh")
        self.assertEqual(classify_script(b"\x51\x20" + b"c" * 32), "p2tr")
        self.assertEqual(classify_script(b"\x6a\x01x"), "op_return")

    def test_disassembles_pushes_and_opcodes(self):
        result = disassemble(bytes.fromhex("76a90301020388ac"))
        self.assertEqual([item["name"] for item in result], [
            "OP_DUP", "OP_HASH160", "PUSH_BYTES_3", "OP_EQUALVERIFY", "OP_CHECKSIG"
        ])
        self.assertEqual(result[2]["data"], "010203")

    def test_marks_truncated_push(self):
        result = disassemble(bytes.fromhex("05aabb"))
        self.assertEqual(result[0]["error"], "truncated pushed data")


if __name__ == "__main__":
    unittest.main()
