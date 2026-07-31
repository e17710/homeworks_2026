"""Command-line interface for the Bitcoin blockchain teaching lab."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .block import parse_block_hex
from .errors import BitcoinLabError
from .rpc import BitcoinRPC
from .transaction import parse_transaction_hex
from .verification import verify_transaction_inputs
from .workflows import create_and_sign_payment, initialize_testnet4, run_regtest_demo


RPC_DEFAULTS = {"regtest": "http://127.0.0.1:18443", "testnet4": "http://127.0.0.1:48332"}


def _default_cookie(network: str) -> str:
    directory = "regtest" if network == "regtest" else "testnet4"
    return str(Path.home() / ".bitcoin" / directory / ".cookie")


def _add_rpc_options(parser: argparse.ArgumentParser, *, default_network: str) -> None:
    parser.add_argument("--network", choices=("regtest", "testnet4"), default=default_network)
    parser.add_argument("--rpc-url", help="Bitcoin Core RPC URL")
    parser.add_argument("--rpc-cookie", help="RPC cookie file; defaults to the selected network data dir")
    parser.add_argument("--rpc-user", default=os.getenv("BITCOIN_RPC_USER"))
    parser.add_argument("--rpc-password", default=os.getenv("BITCOIN_RPC_PASSWORD"))


def _rpc(args: argparse.Namespace, wallet: str | None = None) -> BitcoinRPC:
    cookie = args.rpc_cookie
    if cookie is None and not (args.rpc_user is not None and args.rpc_password is not None):
        cookie = _default_cookie(args.network)
    return BitcoinRPC(
        args.rpc_url or RPC_DEFAULTS[args.network],
        cookie_file=cookie,
        rpc_user=args.rpc_user,
        rpc_password=args.rpc_password,
        wallet=wallet,
    )


def _write_json(report: dict, path: str | None) -> None:
    if not path:
        return
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"JSON report: {output}")


def _read_hex_argument(args: argparse.Namespace, kind: str) -> str:
    if args.hex:
        return args.hex
    if args.file:
        return Path(args.file).read_text(encoding="utf-8").strip()
    rpc = _rpc(args)
    if kind == "tx":
        params = [args.txid, False]
        if args.block_hash:
            params.append(args.block_hash)
        return rpc.call("getrawtransaction", *params)
    block_hash = args.block_hash
    if args.height is not None:
        block_hash = rpc.call("getblockhash", args.height)
    return rpc.call("getblock", block_hash, 0)


def _cmd_parse_tx(args: argparse.Namespace) -> None:
    report = parse_transaction_hex(_read_hex_argument(args, "tx"))
    if args.prevouts:
        prevouts = json.loads(Path(args.prevouts).read_text(encoding="utf-8"))
        report["summary"]["input_verification"] = verify_transaction_inputs(report["summary"], prevouts)
    tx = report["summary"]
    print(f"Transaction {tx['txid']}")
    print(f"  segwit={tx['segwit']} inputs={tx['input_count']} outputs={tx['output_count']}")
    print(f"  size={tx['size']} bytes vsize={tx['vsize']} weight={tx['weight']}")
    for output in tx["outputs"]:
        print(f"  output[{output['index']}]: {output['value_sats']} sat, {output['script_type']}")
    _write_json(report, args.json)


def _cmd_parse_block(args: argparse.Namespace) -> None:
    report = parse_block_hex(_read_hex_argument(args, "block"))
    block = report["summary"]
    print(f"Block {block['block_hash']}")
    print(f"  size={block['size']} bytes transactions={block['transaction_count']}")
    print(f"  merkle_valid={block['validations']['merkle_root']['valid']}")
    print(f"  proof_of_work_valid={block['validations']['proof_of_work']['valid']}")
    _write_json(report, args.json)


def _cmd_regtest_demo(args: argparse.Namespace) -> None:
    report = run_regtest_demo(_rpc(args), amount_sats=args.amount_sats, fee_sats=args.fee_sats)
    txid = report["transaction"]["broadcast_txid"]
    print(f"Regtest transaction: {txid}")
    print(f"Confirmation block: {report['confirmation_block_hash']}")
    print(f"Transaction found in block: {report['transaction_found_in_block']}")
    _write_json(report, args.json)


def _cmd_init_testnet4(args: argparse.Namespace) -> None:
    report = initialize_testnet4(_rpc(args), args.wallet)
    print(f"Testnet4 wallet: {report['wallet']}")
    print(f"Funding address: {report['funding_address']}")
    print(f"Current balance: {report['balance_sats']} sat")
    _write_json(report, args.json)


def _cmd_send(args: argparse.Namespace) -> None:
    wallet_rpc = _rpc(args, args.wallet)
    report = create_and_sign_payment(
        wallet_rpc,
        network=args.network,
        destination=args.destination,
        amount_sats=args.amount_sats,
        fee_sats=args.fee_sats,
        broadcast=args.broadcast,
    )
    tx = report["transaction_report"]["summary"]
    print(f"Signed transaction: {tx['txid']}")
    print(f"Mempool allowed: {report['mempool_acceptance'].get('allowed', False)}")
    print(f"Broadcast: {report['broadcast_txid'] or 'no (--broadcast not supplied)'}")
    _write_json(report, args.json)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bitcoin-lab", description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    tx = subparsers.add_parser("parse-tx", help="parse a raw transaction")
    sources = tx.add_mutually_exclusive_group(required=True)
    sources.add_argument("--hex")
    sources.add_argument("--file")
    sources.add_argument("--txid")
    tx.add_argument("--block-hash", help="containing block, useful without txindex")
    tx.add_argument("--prevouts", help="JSON map of txid:vout to value_sats/script_pubkey")
    tx.add_argument("--json")
    _add_rpc_options(tx, default_network="testnet4")
    tx.set_defaults(handler=_cmd_parse_tx)

    block = subparsers.add_parser("parse-block", help="parse a complete raw block")
    sources = block.add_mutually_exclusive_group(required=True)
    sources.add_argument("--hex")
    sources.add_argument("--file")
    sources.add_argument("--block-hash")
    sources.add_argument("--height", type=int)
    block.add_argument("--json")
    _add_rpc_options(block, default_network="testnet4")
    block.set_defaults(handler=_cmd_parse_block)

    regtest = subparsers.add_parser("regtest-demo", help="mine, pay, confirm, and parse on Regtest")
    regtest.add_argument("--amount-sats", type=int, default=100_000_000)
    regtest.add_argument("--fee-sats", type=int, default=1_000)
    regtest.add_argument("--json", default="reports/regtest-demo.json")
    _add_rpc_options(regtest, default_network="regtest")
    regtest.set_defaults(handler=_cmd_regtest_demo)

    init = subparsers.add_parser("init-testnet4", help="create a wallet and Testnet4 funding address")
    init.add_argument("--wallet", default="bitcoin-lab-testnet4")
    init.add_argument("--json")
    _add_rpc_options(init, default_network="testnet4")
    init.set_defaults(handler=_cmd_init_testnet4)

    send = subparsers.add_parser("send-p2wpkh", help="build and sign a wallet-backed P2WPKH payment")
    send.add_argument("--wallet", required=True)
    send.add_argument("--destination", required=True)
    send.add_argument("--amount-sats", type=int, required=True)
    send.add_argument("--fee-sats", type=int, default=1_000)
    send.add_argument("--broadcast", action="store_true")
    send.add_argument("--json")
    _add_rpc_options(send, default_network="testnet4")
    send.set_defaults(handler=_cmd_send)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.handler(args)
        return 0
    except (BitcoinLabError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
