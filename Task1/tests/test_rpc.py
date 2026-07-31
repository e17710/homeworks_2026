import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from bitcoin_lab.errors import RPCError
from bitcoin_lab.rpc import BitcoinRPC


class FakeResponse:
    def __init__(self, body):
        self.body = json.dumps(body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.body


class FakeOpener:
    def __init__(self, response=None, exception=None):
        self.response = response
        self.exception = exception
        self.request = None

    def open(self, request, timeout=None):
        self.request = request
        if self.exception:
            raise self.exception
        return self.response


class RPCTests(unittest.TestCase):
    def test_calls_wallet_endpoint_with_cookie_auth(self):
        with tempfile.TemporaryDirectory() as directory:
            cookie = Path(directory) / ".cookie"
            cookie.write_text("user:secret")
            rpc = BitcoinRPC("http://127.0.0.1:18443", cookie_file=str(cookie), wallet="lab wallet")
            opener = FakeOpener(FakeResponse({"result": 42, "error": None}))
            with patch("bitcoin_lab.rpc.request.build_opener", return_value=opener) as built:
                self.assertEqual(rpc.call("getblockcount"), 42)
            request = opener.request
            self.assertEqual(request.full_url, "http://127.0.0.1:18443/wallet/lab%20wallet")
            self.assertTrue(request.headers["Authorization"].startswith("Basic "))
            self.assertEqual(built.call_args.args[0].proxies, {})

    def test_surfaces_rpc_and_transport_errors(self):
        rpc = BitcoinRPC("http://localhost", rpc_user="u", rpc_password="p")
        response = FakeResponse({"result": None, "error": {"code": -5, "message": "not found"}})
        with patch("bitcoin_lab.rpc.request.build_opener", return_value=FakeOpener(response)):
            with self.assertRaisesRegex(RPCError, "not found"):
                rpc.call("getblock")
        with patch(
            "bitcoin_lab.rpc.request.build_opener",
            return_value=FakeOpener(exception=URLError("offline")),
        ):
            with self.assertRaisesRegex(RPCError, "transport failure"):
                rpc.call("getblock")

    def test_requires_authentication(self):
        with self.assertRaisesRegex(RPCError, "authentication"):
            BitcoinRPC("http://localhost").call("getblockcount")


if __name__ == "__main__":
    unittest.main()
