"""Minimal raw transaction construction used by the wallet workflows."""

from __future__ import annotations

from .encoding import address_to_script
from .errors import BitcoinLabError
from .transaction import serialize_transaction


DUST_LIMIT_SATS = 330


def build_p2wpkh_payment(
    utxo: dict,
    destination_address: str,
    amount_sats: int,
    change_address: str,
    fee_sats: int,
    network: str,
) -> tuple[str, dict]:
    if amount_sats <= 0 or fee_sats < 0:
        raise BitcoinLabError("amount must be positive and fee cannot be negative")
    input_value = int(utxo["value_sats"])
    change_value = input_value - amount_sats - fee_sats
    if change_value < 0:
        raise BitcoinLabError(
            f"insufficient funds: input={input_value}, amount={amount_sats}, fee={fee_sats} sat"
        )
    outputs = [
        {
            "value_sats": amount_sats,
            "script_pubkey": address_to_script(destination_address, network).hex(),
        }
    ]
    if change_value:
        if change_value < DUST_LIMIT_SATS:
            raise BitcoinLabError(
                f"change of {change_value} sat is below the {DUST_LIMIT_SATS} sat teaching threshold"
            )
        outputs.append(
            {
                "value_sats": change_value,
                "script_pubkey": address_to_script(change_address, network).hex(),
            }
        )
    tx = {
        "version": 2,
        "segwit": False,
        "inputs": [
            {
                "previous_txid": utxo["txid"],
                "previous_vout": int(utxo["vout"]),
                "script_sig": "",
                "sequence": 0xFFFFFFFD,
            }
        ],
        "outputs": outputs,
        "locktime": 0,
    }
    return serialize_transaction(tx, include_witness=False).hex(), tx
