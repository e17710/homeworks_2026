"""Educational verification for standard P2PKH and P2WPKH inputs."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .encoding import encode_varint, hash160, hash256
from .script import classify_script, disassemble
from .transaction import serialize_transaction


SIGHASH_ALL = 1


def _outpoint(txin: dict) -> bytes:
    return bytes.fromhex(txin["previous_txid"])[::-1] + int(txin["previous_vout"]).to_bytes(4, "little")


def _serialize_output(txout: dict) -> bytes:
    script = bytes.fromhex(txout["script_pubkey"])
    return int(txout["value_sats"]).to_bytes(8, "little") + encode_varint(len(script)) + script


def bip143_sighash(tx: dict, input_index: int, prevout: dict, sighash_type: int = SIGHASH_ALL) -> bytes:
    if sighash_type != SIGHASH_ALL:
        raise ValueError("only SIGHASH_ALL is supported by the teaching verifier")
    txin = tx["inputs"][input_index]
    prev_script = bytes.fromhex(prevout["script_pubkey"])
    if classify_script(prev_script) != "p2wpkh":
        raise ValueError("BIP143 verifier requires a P2WPKH previous output")
    script_code = b"\x76\xa9\x14" + prev_script[2:] + b"\x88\xac"
    hash_prevouts = hash256(b"".join(_outpoint(item) for item in tx["inputs"]))
    hash_sequence = hash256(
        b"".join(int(item["sequence"]).to_bytes(4, "little") for item in tx["inputs"])
    )
    hash_outputs = hash256(b"".join(_serialize_output(item) for item in tx["outputs"]))
    preimage = b"".join(
        (
            int(tx["version"]).to_bytes(4, "little", signed=True),
            hash_prevouts,
            hash_sequence,
            _outpoint(txin),
            encode_varint(len(script_code)),
            script_code,
            int(prevout["value_sats"]).to_bytes(8, "little"),
            int(txin["sequence"]).to_bytes(4, "little"),
            hash_outputs,
            int(tx["locktime"]).to_bytes(4, "little"),
            sighash_type.to_bytes(4, "little"),
        )
    )
    return hash256(preimage)


def legacy_sighash(tx: dict, input_index: int, prevout: dict, sighash_type: int = SIGHASH_ALL) -> bytes:
    if sighash_type != SIGHASH_ALL:
        raise ValueError("only SIGHASH_ALL is supported by the teaching verifier")
    signing_tx = {
        "version": tx["version"],
        "segwit": False,
        "inputs": [],
        "outputs": tx["outputs"],
        "locktime": tx["locktime"],
    }
    for index, txin in enumerate(tx["inputs"]):
        signing_tx["inputs"].append(
            {
                "previous_txid": txin["previous_txid"],
                "previous_vout": txin["previous_vout"],
                "script_sig": prevout["script_pubkey"] if index == input_index else "",
                "sequence": txin["sequence"],
            }
        )
    preimage = serialize_transaction(signing_tx, include_witness=False) + sighash_type.to_bytes(4, "little")
    return hash256(preimage)


def _verify_ecdsa(public_key: bytes, der_signature: bytes, digest: bytes) -> bool:
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public_key)
        key.verify(der_signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_input(tx: dict, input_index: int, prevout: dict) -> dict:
    txin = tx["inputs"][input_index]
    prev_script = bytes.fromhex(prevout["script_pubkey"])
    script_type = classify_script(prev_script)
    result = {"input_index": input_index, "script_type": script_type, "status": "not_verified"}
    try:
        if script_type == "p2wpkh":
            if len(txin.get("witness", [])) != 2:
                return {**result, "reason": "P2WPKH witness must contain signature and public key"}
            signature_with_type = bytes.fromhex(txin["witness"][0])
            public_key = bytes.fromhex(txin["witness"][1])
            expected_hash = prev_script[2:]
            digest_function = bip143_sighash
        elif script_type == "p2pkh":
            pushes = [item.get("data") for item in disassemble(bytes.fromhex(txin["script_sig"])) if item.get("data")]
            if len(pushes) != 2:
                return {**result, "reason": "P2PKH scriptSig must push signature and public key"}
            signature_with_type = bytes.fromhex(pushes[0])
            public_key = bytes.fromhex(pushes[1])
            expected_hash = prev_script[3:23]
            digest_function = legacy_sighash
        else:
            return {**result, "reason": "only P2PKH and P2WPKH are supported"}
        if not signature_with_type:
            return {**result, "reason": "empty signature"}
        sighash_type = signature_with_type[-1]
        if hash160(public_key) != expected_hash:
            return {**result, "status": "invalid", "reason": "public key hash does not match prevout"}
        digest = digest_function(tx, input_index, prevout, sighash_type)
        valid = _verify_ecdsa(public_key, signature_with_type[:-1], digest)
        return {
            **result,
            "status": "valid" if valid else "invalid",
            "signature_hash": digest.hex(),
            "sighash_type": sighash_type,
        }
    except (KeyError, ValueError, IndexError) as exc:
        return {**result, "status": "invalid", "reason": str(exc)}


def verify_transaction_inputs(tx: dict, prevouts: dict[str, dict]) -> list[dict]:
    results = []
    for index, txin in enumerate(tx["inputs"]):
        if tx.get("coinbase"):
            results.append({"input_index": index, "status": "not_applicable", "reason": "coinbase input"})
            continue
        key = f"{txin['previous_txid']}:{txin['previous_vout']}"
        if key not in prevouts:
            results.append({"input_index": index, "status": "not_verified", "reason": "prevout not supplied"})
            continue
        results.append(verify_input(tx, index, prevouts[key]))
    return results
