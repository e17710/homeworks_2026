"""Raw Bitcoin block parsing and header/Merkle/PoW validation."""

from __future__ import annotations

from .encoding import ByteReader, hash256
from .errors import ParseError
from .transaction import parse_transaction


def compact_target(bits: int) -> int:
    exponent = bits >> 24
    coefficient = bits & 0x007FFFFF
    negative = bool(bits & 0x00800000)
    if negative or coefficient == 0:
        raise ParseError(f"invalid compact difficulty target: 0x{bits:08x}")
    if exponent <= 3:
        return coefficient >> (8 * (3 - exponent))
    return coefficient << (8 * (exponent - 3))


def calculate_merkle_root(txids: list[str]) -> str | None:
    if not txids:
        return None
    layer = [bytes.fromhex(txid)[::-1] for txid in txids]
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [hash256(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0][::-1].hex()


def parse_block_hex(raw_hex: str) -> dict:
    try:
        raw = bytes.fromhex("".join(raw_hex.split()))
    except ValueError as exc:
        raise ParseError("block is not valid hexadecimal") from exc
    reader = ByteReader(raw)
    header_start = reader.offset
    version = reader.read_uint(4, "block.header.version")
    previous_hash = reader.read(32, "block.header.previous_hash")[::-1].hex()
    merkle_root = reader.read(32, "block.header.merkle_root")[::-1].hex()
    timestamp = reader.read_uint(4, "block.header.timestamp")
    bits = reader.read_uint(4, "block.header.bits")
    nonce = reader.read_uint(4, "block.header.nonce")
    header = raw[header_start : reader.offset]
    tx_count = reader.read_varint("block.transaction_count")
    if tx_count > 4_000_000:
        raise ParseError(f"block has unreasonable transaction count {tx_count}")
    transactions = [parse_transaction(reader, f"block.transactions[{i}]") for i in range(tx_count)]
    if reader.remaining():
        raise ParseError(f"block has {reader.remaining()} trailing bytes")

    block_hash = hash256(header)[::-1].hex()
    target = compact_target(bits)
    calculated_merkle = calculate_merkle_root([tx["txid"] for tx in transactions])
    validations = {
        "merkle_root": {
            "valid": calculated_merkle == merkle_root,
            "header": merkle_root,
            "calculated": calculated_merkle,
        },
        "proof_of_work": {
            "valid": int(block_hash, 16) <= target,
            "block_hash_integer": str(int(block_hash, 16)),
            "target_integer": str(target),
            "target_hex": f"{target:064x}",
        },
    }
    summary = {
        "block_hash": block_hash,
        "header": {
            "version": version,
            "previous_hash": previous_hash,
            "merkle_root": merkle_root,
            "timestamp": timestamp,
            "bits": f"{bits:08x}",
            "nonce": nonce,
            "raw": header.hex(),
        },
        "transaction_count": tx_count,
        "size": len(raw),
        "transactions": transactions,
        "validations": validations,
    }
    return {"kind": "block", "summary": summary, "byte_trace": reader.trace}
