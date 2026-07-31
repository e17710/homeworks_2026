"""Bitcoin Script disassembly and standard output classification."""

from __future__ import annotations


OPCODES = {
    0x00: "OP_0",
    0x4C: "OP_PUSHDATA1",
    0x4D: "OP_PUSHDATA2",
    0x4E: "OP_PUSHDATA4",
    0x4F: "OP_1NEGATE",
    **{value: f"OP_{value - 0x50}" for value in range(0x51, 0x61)},
    0x63: "OP_IF",
    0x64: "OP_NOTIF",
    0x67: "OP_ELSE",
    0x68: "OP_ENDIF",
    0x69: "OP_VERIFY",
    0x6A: "OP_RETURN",
    0x75: "OP_DROP",
    0x76: "OP_DUP",
    0x7C: "OP_SWAP",
    0x87: "OP_EQUAL",
    0x88: "OP_EQUALVERIFY",
    0x8B: "OP_1ADD",
    0x8C: "OP_1SUB",
    0x93: "OP_ADD",
    0x94: "OP_SUB",
    0x9A: "OP_BOOLAND",
    0x9B: "OP_BOOLOR",
    0xA6: "OP_RIPEMD160",
    0xA7: "OP_SHA1",
    0xA8: "OP_SHA256",
    0xA9: "OP_HASH160",
    0xAA: "OP_HASH256",
    0xAB: "OP_CODESEPARATOR",
    0xAC: "OP_CHECKSIG",
    0xAD: "OP_CHECKSIGVERIFY",
    0xAE: "OP_CHECKMULTISIG",
    0xAF: "OP_CHECKMULTISIGVERIFY",
    0xB1: "OP_CHECKLOCKTIMEVERIFY",
    0xB2: "OP_CHECKSEQUENCEVERIFY",
}


def disassemble(script: bytes) -> list[dict]:
    operations: list[dict] = []
    offset = 0
    while offset < len(script):
        start = offset
        opcode = script[offset]
        offset += 1
        item = {
            "offset": start,
            "opcode": f"0x{opcode:02x}",
            "name": OPCODES.get(opcode, f"OP_UNKNOWN_0x{opcode:02x}"),
        }
        push_size = None
        if 1 <= opcode <= 75:
            push_size = opcode
            item["name"] = f"PUSH_BYTES_{opcode}"
        elif opcode in (0x4C, 0x4D, 0x4E):
            length_size = {0x4C: 1, 0x4D: 2, 0x4E: 4}[opcode]
            if offset + length_size > len(script):
                item["error"] = "truncated push length"
                operations.append(item)
                break
            push_size = int.from_bytes(script[offset : offset + length_size], "little")
            item["length_hex"] = script[offset : offset + length_size].hex()
            offset += length_size
        if push_size is not None:
            end = offset + push_size
            item["push_size"] = push_size
            item["data"] = script[offset:end].hex()
            if end > len(script):
                item["error"] = "truncated pushed data"
                offset = len(script)
            else:
                offset = end
        item["raw"] = script[start:offset].hex()
        operations.append(item)
    return operations


def classify_script(script: bytes) -> str:
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[-2:] == b"\x88\xac":
        return "p2pkh"
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[-1:] == b"\x87":
        return "p2sh"
    if len(script) == 22 and script[:2] == b"\x00\x14":
        return "p2wpkh"
    if len(script) == 34 and script[:2] == b"\x00\x20":
        return "p2wsh"
    if len(script) == 34 and script[:2] == b"\x51\x20":
        return "p2tr"
    if script[:1] == b"\x6a":
        return "op_return"
    if not script:
        return "empty"
    return "unknown"
