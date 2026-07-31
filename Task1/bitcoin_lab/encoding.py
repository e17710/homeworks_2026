"""Bitcoin hashes, integer encodings, addresses, and traced byte reading."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .errors import ParseError


BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    return sha256(sha256(data))


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", sha256(data)).digest()


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("CompactSize cannot encode a negative value")
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xFFFFFFFF:
        return b"\xfe" + value.to_bytes(4, "little")
    if value <= 0xFFFFFFFFFFFFFFFF:
        return b"\xff" + value.to_bytes(8, "little")
    raise ValueError("CompactSize value exceeds uint64")


def decode_varint_bytes(raw: bytes) -> int:
    prefix = raw[0]
    return prefix if prefix < 0xFD else int.from_bytes(raw[1:], "little")


def bits_for(raw: bytes) -> list[str]:
    return [f"{byte:08b}" for byte in raw]


@dataclass
class ByteReader:
    data: bytes
    offset: int = 0
    trace: list[dict] = field(default_factory=list)

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def read(self, size: int, field_name: str, *, endian: str | None = None) -> bytes:
        if size < 0 or self.offset + size > len(self.data):
            raise ParseError(
                f"{field_name}: need {size} bytes at offset {self.offset}, "
                f"only {self.remaining()} remain"
            )
        start = self.offset
        raw = self.data[start : start + size]
        self.offset += size
        item = {
            "field": field_name,
            "offset": start,
            "length": size,
            "hex": raw.hex(),
            "bits": bits_for(raw),
        }
        if endian:
            item["integer"] = int.from_bytes(raw, endian)
            item["endian"] = endian
        self.trace.append(item)
        return raw

    def read_uint(self, size: int, field_name: str, endian: str = "little") -> int:
        return int.from_bytes(self.read(size, field_name, endian=endian), endian)

    def read_varint(self, field_name: str) -> int:
        start = self.offset
        trace_start = len(self.trace)
        prefix = self.read(1, f"{field_name}.prefix")[0]
        if prefix < 0xFD:
            value, raw = prefix, bytes([prefix])
        else:
            size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[prefix]
            payload = self.read(size, f"{field_name}.value", endian="little")
            value, raw = int.from_bytes(payload, "little"), bytes([prefix]) + payload
            minimum = {0xFD: 0xFD, 0xFE: 0x10000, 0xFF: 0x100000000}[prefix]
            if value < minimum:
                raise ParseError(f"{field_name}: non-canonical CompactSize encoding")
        del self.trace[trace_start:]
        self.trace.append(
            {
                "field": field_name,
                "offset": start,
                "length": len(raw),
                "hex": raw.hex(),
                "bits": bits_for(raw),
                "integer": value,
                "encoding": "CompactSize",
            }
        )
        return value


def base58check_decode(text: str) -> tuple[int, bytes]:
    if not text:
        raise ValueError("empty Base58Check string")
    number = 0
    try:
        for char in text:
            number = number * 58 + BASE58_ALPHABET.index(char)
    except ValueError as exc:
        raise ValueError("invalid Base58 character") from exc
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    body = b"\x00" * (len(text) - len(text.lstrip("1"))) + body
    if len(body) < 5:
        raise ValueError("Base58Check value is too short")
    payload, checksum = body[:-4], body[-4:]
    if hash256(payload)[:4] != checksum:
        raise ValueError("Base58Check checksum mismatch")
    return payload[0], payload[1:]


def _bech32_polymod(values: list[int]) -> int:
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(generators):
            if (top >> index) & 1:
                chk ^= generator
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def convert_bits(data: list[int], from_bits: int, to_bits: int, pad: bool) -> list[int]:
    accumulator = 0
    bit_count = 0
    result: list[int] = []
    max_value = (1 << to_bits) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            raise ValueError("invalid value for bit conversion")
        accumulator = (accumulator << from_bits) | value
        bit_count += from_bits
        while bit_count >= to_bits:
            bit_count -= to_bits
            result.append((accumulator >> bit_count) & max_value)
    if pad and bit_count:
        result.append((accumulator << (to_bits - bit_count)) & max_value)
    elif not pad and (bit_count >= from_bits or ((accumulator << (to_bits - bit_count)) & max_value)):
        raise ValueError("invalid Bech32 padding")
    return result


def segwit_address_decode(address: str) -> tuple[str, int, bytes]:
    if address.lower() != address and address.upper() != address:
        raise ValueError("mixed-case Bech32 address")
    address = address.lower()
    separator = address.rfind("1")
    if separator < 1 or separator + 7 > len(address):
        raise ValueError("invalid Bech32 separator position")
    hrp = address[:separator]
    try:
        values = [BECH32_CHARSET.index(char) for char in address[separator + 1 :]]
    except ValueError as exc:
        raise ValueError("invalid Bech32 character") from exc
    if not values[:-6]:
        raise ValueError("missing witness program")
    witness_version = values[0]
    constant = 1 if witness_version == 0 else 0x2BC830A3
    if _bech32_polymod(_bech32_hrp_expand(hrp) + values) != constant:
        raise ValueError("Bech32 checksum mismatch")
    program = bytes(convert_bits(values[1:-6], 5, 8, False))
    if witness_version > 16 or not 2 <= len(program) <= 40:
        raise ValueError("invalid witness program")
    if witness_version == 0 and len(program) not in (20, 32):
        raise ValueError("invalid v0 witness program length")
    return hrp, witness_version, program


def address_to_script(address: str, network: str) -> bytes:
    params = {
        "main": ({0x00}, {0x05}, "bc"),
        "testnet4": ({0x6F}, {0xC4}, "tb"),
        "regtest": ({0x6F}, {0xC4}, "bcrt"),
    }
    if network not in params:
        raise ValueError(f"unsupported network: {network}")
    p2pkh_versions, p2sh_versions, expected_hrp = params[network]
    if address.lower().startswith(("bc1", "tb1", "bcrt1")):
        hrp, version, program = segwit_address_decode(address)
        if hrp != expected_hrp:
            raise ValueError(f"address belongs to {hrp}, expected {expected_hrp}")
        opcode = 0 if version == 0 else 0x50 + version
        return bytes([opcode, len(program)]) + program
    version, payload = base58check_decode(address)
    if len(payload) != 20:
        raise ValueError("legacy address payload must be 20 bytes")
    if version in p2pkh_versions:
        return b"\x76\xa9\x14" + payload + b"\x88\xac"
    if version in p2sh_versions:
        return b"\xa9\x14" + payload + b"\x87"
    raise ValueError("address version does not match selected network")
