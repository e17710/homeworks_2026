"""Raw Bitcoin transaction parsing, serialization, and identifiers."""

from __future__ import annotations

from .encoding import ByteReader, encode_varint, hash256
from .errors import ParseError
from .script import classify_script, disassemble


def serialize_transaction(tx: dict, *, include_witness: bool = True) -> bytes:
    has_witness = include_witness and tx.get("segwit", False)
    result = bytearray(int(tx["version"]).to_bytes(4, "little", signed=True))
    if has_witness:
        result.extend(b"\x00\x01")
    result.extend(encode_varint(len(tx["inputs"])))
    for txin in tx["inputs"]:
        result.extend(bytes.fromhex(txin["previous_txid"])[::-1])
        result.extend(int(txin["previous_vout"]).to_bytes(4, "little"))
        script = bytes.fromhex(txin["script_sig"])
        result.extend(encode_varint(len(script)))
        result.extend(script)
        result.extend(int(txin["sequence"]).to_bytes(4, "little"))
    result.extend(encode_varint(len(tx["outputs"])))
    for txout in tx["outputs"]:
        script = bytes.fromhex(txout["script_pubkey"])
        result.extend(int(txout["value_sats"]).to_bytes(8, "little"))
        result.extend(encode_varint(len(script)))
        result.extend(script)
    if has_witness:
        for txin in tx["inputs"]:
            witness = txin.get("witness", [])
            result.extend(encode_varint(len(witness)))
            for item_hex in witness:
                item = bytes.fromhex(item_hex)
                result.extend(encode_varint(len(item)))
                result.extend(item)
    result.extend(int(tx["locktime"]).to_bytes(4, "little"))
    return bytes(result)


def parse_transaction(reader: ByteReader, field_prefix: str = "transaction") -> dict:
    start = reader.offset
    version = reader.read_uint(4, f"{field_prefix}.version")
    segwit = reader.remaining() >= 2 and reader.data[reader.offset] == 0 and reader.data[reader.offset + 1] != 0
    marker = flag = None
    if segwit:
        marker = reader.read_uint(1, f"{field_prefix}.segwit_marker")
        flag = reader.read_uint(1, f"{field_prefix}.segwit_flag")
        if flag != 1:
            raise ParseError(f"{field_prefix}: unsupported witness flag {flag}")

    input_count = reader.read_varint(f"{field_prefix}.input_count")
    if input_count > 1_000_000:
        raise ParseError(f"{field_prefix}: unreasonable input count {input_count}")
    inputs: list[dict] = []
    for index in range(input_count):
        prefix = f"{field_prefix}.inputs[{index}]"
        previous_hash_raw = reader.read(32, f"{prefix}.previous_txid")
        previous_vout = reader.read_uint(4, f"{prefix}.previous_vout")
        script_length = reader.read_varint(f"{prefix}.script_sig_length")
        script = reader.read(script_length, f"{prefix}.script_sig")
        sequence = reader.read_uint(4, f"{prefix}.sequence")
        inputs.append(
            {
                "previous_txid": previous_hash_raw[::-1].hex(),
                "previous_vout": previous_vout,
                "script_sig_length": script_length,
                "script_sig": script.hex(),
                "script_sig_asm": disassemble(script),
                "sequence": sequence,
                "witness": [],
            }
        )

    output_count = reader.read_varint(f"{field_prefix}.output_count")
    if output_count > 1_000_000:
        raise ParseError(f"{field_prefix}: unreasonable output count {output_count}")
    outputs: list[dict] = []
    for index in range(output_count):
        prefix = f"{field_prefix}.outputs[{index}]"
        value = reader.read_uint(8, f"{prefix}.value_sats")
        script_length = reader.read_varint(f"{prefix}.script_pubkey_length")
        script = reader.read(script_length, f"{prefix}.script_pubkey")
        outputs.append(
            {
                "index": index,
                "value_sats": value,
                "script_pubkey_length": script_length,
                "script_pubkey": script.hex(),
                "script_type": classify_script(script),
                "script_pubkey_asm": disassemble(script),
            }
        )

    if segwit:
        for index, txin in enumerate(inputs):
            prefix = f"{field_prefix}.inputs[{index}].witness"
            item_count = reader.read_varint(f"{prefix}.item_count")
            if item_count > 10_000:
                raise ParseError(f"{prefix}: unreasonable item count {item_count}")
            for item_index in range(item_count):
                size = reader.read_varint(f"{prefix}[{item_index}].length")
                item = reader.read(size, f"{prefix}[{item_index}].data")
                txin["witness"].append(item.hex())

    locktime = reader.read_uint(4, f"{field_prefix}.locktime")
    end = reader.offset
    tx = {
        "version": version,
        "segwit": segwit,
        "marker": marker,
        "flag": flag,
        "input_count": input_count,
        "inputs": inputs,
        "output_count": output_count,
        "outputs": outputs,
        "locktime": locktime,
        "coinbase": bool(
            input_count == 1
            and inputs[0]["previous_txid"] == "00" * 32
            and inputs[0]["previous_vout"] == 0xFFFFFFFF
        ),
        "offset": start,
        "size": end - start,
        "raw": reader.data[start:end].hex(),
    }
    stripped = serialize_transaction(tx, include_witness=False)
    full = reader.data[start:end]
    tx["stripped_size"] = len(stripped)
    tx["weight"] = len(stripped) * 3 + len(full)
    tx["vsize"] = (tx["weight"] + 3) // 4
    tx["txid"] = hash256(stripped)[::-1].hex()
    tx["wtxid"] = hash256(full)[::-1].hex()
    return tx


def parse_transaction_hex(raw_hex: str) -> dict:
    try:
        raw = bytes.fromhex("".join(raw_hex.split()))
    except ValueError as exc:
        raise ParseError("transaction is not valid hexadecimal") from exc
    reader = ByteReader(raw)
    tx = parse_transaction(reader)
    if reader.remaining():
        raise ParseError(f"transaction has {reader.remaining()} trailing bytes")
    return {"kind": "transaction", "summary": tx, "byte_trace": reader.trace}
