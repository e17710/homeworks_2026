import unittest

from bitcoin_lab.errors import BitcoinLabError
from bitcoin_lab.workflows import create_and_sign_payment


ADDRESS = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"


class FakeWalletRPC:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.calls = []

    def call(self, method, *params):
        self.calls.append((method, params))
        if method == "listunspent":
            return [{
                "txid": "11" * 32,
                "vout": 0,
                "amount": 0.001,
                "scriptPubKey": "0014" + "00" * 20,
                "spendable": True,
                "confirmations": 6,
            }]
        if method == "getrawchangeaddress":
            return ADDRESS
        if method == "signrawtransactionwithwallet":
            return {"complete": True, "hex": params[0]}
        if method == "testmempoolaccept":
            result = {"allowed": self.allowed}
            if not self.allowed:
                result["reject-reason"] = "test rejection"
            return [result]
        if method == "sendrawtransaction":
            return "22" * 32
        raise AssertionError(f"unexpected RPC call {method}")


class WorkflowTests(unittest.TestCase):
    def test_dry_run_never_broadcasts(self):
        rpc = FakeWalletRPC()
        result = create_and_sign_payment(
            rpc,
            network="regtest",
            destination=ADDRESS,
            amount_sats=40_000,
            fee_sats=1_000,
            broadcast=False,
        )
        self.assertIsNone(result["broadcast_txid"])
        self.assertNotIn("sendrawtransaction", [method for method, _ in rpc.calls])

    def test_rejection_prevents_requested_broadcast(self):
        rpc = FakeWalletRPC(allowed=False)
        with self.assertRaisesRegex(BitcoinLabError, "test rejection"):
            create_and_sign_payment(
                rpc,
                network="regtest",
                destination=ADDRESS,
                amount_sats=40_000,
                fee_sats=1_000,
                broadcast=True,
            )
        self.assertNotIn("sendrawtransaction", [method for method, _ in rpc.calls])

    def test_allowed_transaction_can_broadcast(self):
        rpc = FakeWalletRPC()
        result = create_and_sign_payment(
            rpc,
            network="regtest",
            destination=ADDRESS,
            amount_sats=40_000,
            fee_sats=1_000,
            broadcast=True,
        )
        self.assertEqual(result["broadcast_txid"], "22" * 32)


if __name__ == "__main__":
    unittest.main()
