"""Wallet-backed Regtest and Testnet4 teaching workflows."""

from __future__ import annotations

from decimal import Decimal

from .block import parse_block_hex
from .builder import build_p2wpkh_payment
from .errors import BitcoinLabError, RPCError
from .rpc import BitcoinRPC
from .transaction import parse_transaction_hex
from .verification import verify_transaction_inputs


SATOSHIS_PER_BTC = Decimal(100_000_000)


def btc_to_sats(value: object) -> int:
    return int(Decimal(str(value)) * SATOSHIS_PER_BTC)


def _ensure_wallet(root_rpc: BitcoinRPC, name: str) -> BitcoinRPC:
    loaded = root_rpc.call("listwallets")
    if name not in loaded:
        known = {item["name"] for item in root_rpc.call("listwalletdir")["wallets"]}
        if name in known:
            root_rpc.call("loadwallet", name)
        else:
            root_rpc.call("createwallet", name)
    return root_rpc.for_wallet(name)


def _wallet_utxos(wallet_rpc: BitcoinRPC) -> list[dict]:
    result = []
    for item in wallet_rpc.call("listunspent", 1):
        script = item.get("scriptPubKey", "")
        if not item.get("spendable", False) or not (script.startswith("0014") and len(script) == 44):
            continue
        result.append(
            {
                "txid": item["txid"],
                "vout": item["vout"],
                "value_sats": btc_to_sats(item["amount"]),
                "script_pubkey": script,
                "confirmations": item.get("confirmations", 0),
            }
        )
    return sorted(result, key=lambda item: item["value_sats"], reverse=True)


def create_and_sign_payment(
    wallet_rpc: BitcoinRPC,
    *,
    network: str,
    destination: str,
    amount_sats: int,
    fee_sats: int,
    broadcast: bool,
) -> dict:
    utxos = _wallet_utxos(wallet_rpc)
    eligible = [item for item in utxos if item["value_sats"] >= amount_sats + fee_sats]
    if not eligible:
        raise BitcoinLabError(
            f"wallet has no P2WPKH UTXO worth at least {amount_sats + fee_sats} sat"
        )
    utxo = eligible[0]
    change_address = wallet_rpc.call("getrawchangeaddress", "bech32")
    unsigned_hex, _ = build_p2wpkh_payment(
        utxo, destination, amount_sats, change_address, fee_sats, network
    )
    signed = wallet_rpc.call("signrawtransactionwithwallet", unsigned_hex)
    if not signed.get("complete"):
        raise BitcoinLabError(f"wallet could not fully sign transaction: {signed.get('errors', [])}")
    signed_hex = signed["hex"]
    acceptance = wallet_rpc.call("testmempoolaccept", [signed_hex])[0]
    parsed = parse_transaction_hex(signed_hex)
    parsed["summary"]["input_verification"] = verify_transaction_inputs(
        parsed["summary"],
        {
            f"{utxo['txid']}:{utxo['vout']}": {
                "value_sats": utxo["value_sats"],
                "script_pubkey": utxo["script_pubkey"],
            }
        },
    )
    result = {
        "network": network,
        "broadcast_requested": broadcast,
        "selected_utxo": utxo,
        "destination": destination,
        "change_address": change_address,
        "amount_sats": amount_sats,
        "fee_sats": fee_sats,
        "unsigned_hex": unsigned_hex,
        "signed_hex": signed_hex,
        "mempool_acceptance": acceptance,
        "transaction_report": parsed,
        "broadcast_txid": None,
    }
    if broadcast:
        if not acceptance.get("allowed"):
            raise BitcoinLabError(
                f"transaction rejected by mempool: {acceptance.get('reject-reason', 'unknown reason')}"
            )
        result["broadcast_txid"] = wallet_rpc.call("sendrawtransaction", signed_hex)
    return result


def initialize_testnet4(root_rpc: BitcoinRPC, wallet_name: str) -> dict:
    wallet = _ensure_wallet(root_rpc, wallet_name)
    address = wallet.call("getnewaddress", "bitcoin-lab-faucet", "bech32")
    return {
        "network": "testnet4",
        "wallet": wallet_name,
        "funding_address": address,
        "balance_sats": btc_to_sats(wallet.call("getbalance")),
        "next_step": "Fund this address with a Testnet4 faucet, then run send-p2wpkh.",
    }


def run_regtest_demo(
    root_rpc: BitcoinRPC,
    *,
    amount_sats: int = 100_000_000,
    fee_sats: int = 1_000,
) -> dict:
    miner = _ensure_wallet(root_rpc, "bitcoin-lab-miner")
    receiver = _ensure_wallet(root_rpc, "bitcoin-lab-receiver")
    mining_address = miner.call("getnewaddress", "bitcoin-lab-mining", "bech32")
    if not any(item["value_sats"] >= amount_sats + fee_sats for item in _wallet_utxos(miner)):
        miner.call("generatetoaddress", 101, mining_address)
    destination = receiver.call("getnewaddress", "bitcoin-lab-payment", "bech32")
    payment = create_and_sign_payment(
        miner,
        network="regtest",
        destination=destination,
        amount_sats=amount_sats,
        fee_sats=fee_sats,
        broadcast=True,
    )
    confirmation_block = miner.call("generatetoaddress", 1, mining_address)[0]
    raw_block = root_rpc.call("getblock", confirmation_block, 0)
    block_report = parse_block_hex(raw_block)
    txids = [tx["txid"] for tx in block_report["summary"]["transactions"]]
    txid = payment["broadcast_txid"]
    return {
        "network": "regtest",
        "miner_wallet": "bitcoin-lab-miner",
        "receiver_wallet": "bitcoin-lab-receiver",
        "mining_address": mining_address,
        "receiver_address": destination,
        "transaction": payment,
        "confirmation_block_hash": confirmation_block,
        "transaction_found_in_block": txid in txids,
        "block_report": block_report,
    }
