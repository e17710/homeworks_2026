"""Small Bitcoin Core JSON-RPC client using only the Python standard library."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from urllib import error, parse, request

from .errors import RPCError


class BitcoinRPC:
    def __init__(
        self,
        url: str,
        *,
        cookie_file: str | None = None,
        rpc_user: str | None = None,
        rpc_password: str | None = None,
        wallet: str | None = None,
        timeout: int = 30,
    ) -> None:
        self.base_url = url.rstrip("/")
        self.cookie_file = cookie_file
        self.rpc_user = rpc_user
        self.rpc_password = rpc_password
        self.wallet = wallet
        self.timeout = timeout
        self.request_id = 0

    def for_wallet(self, wallet: str) -> "BitcoinRPC":
        return BitcoinRPC(
            self.base_url,
            cookie_file=self.cookie_file,
            rpc_user=self.rpc_user,
            rpc_password=self.rpc_password,
            wallet=wallet,
            timeout=self.timeout,
        )

    def _credentials(self) -> str:
        if self.cookie_file:
            try:
                return Path(self.cookie_file).expanduser().read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise RPCError(f"cannot read RPC cookie {self.cookie_file}: {exc}") from exc
        if self.rpc_user is not None and self.rpc_password is not None:
            return f"{self.rpc_user}:{self.rpc_password}"
        raise RPCError("RPC authentication requires --rpc-cookie or BITCOIN_RPC_USER/PASSWORD")

    def call(self, method: str, *params: object) -> object:
        self.request_id += 1
        endpoint = self.base_url
        if self.wallet:
            endpoint += "/wallet/" + parse.quote(self.wallet, safe="")
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": list(params)}
        ).encode()
        credentials = base64.b64encode(self._credentials().encode()).decode()
        req = request.Request(
            endpoint,
            data=payload,
            headers={"Content-Type": "application/json", "Authorization": f"Basic {credentials}"},
        )
        # RPC credentials and loopback requests must never be forwarded through
        # HTTP(S)_PROXY inherited from the shell.
        opener = request.build_opener(request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=self.timeout) as response:
                body = json.loads(response.read())
        except error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            raise RPCError(f"RPC HTTP {exc.code}: {detail}") from exc
        except (error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RPCError(f"RPC transport failure: {exc}") from exc
        if body.get("error"):
            rpc_error = body["error"]
            raise RPCError(f"RPC {method} failed ({rpc_error.get('code')}): {rpc_error.get('message')}")
        return body.get("result")
