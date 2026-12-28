"""Shared by the `*_snarkjs_to_aiken.py` scripts: reading SnarkJS's JSON files,
checking and encoding their numbers and points, and printing Aiken constants."""

import json
import sys
from pathlib import Path

# BLS12-381 base field prime p and scalar field order r.
P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def fail(message):
    sys.exit(f"{Path(sys.argv[0]).stem}: {message}")


def fp_hex(value, where):
    n = int(value)
    if not 0 <= n < P:
        fail(f"{where}: coordinate {n} is not below p")
    return n.to_bytes(48, "big").hex()


def scalar(value, where):
    n = int(value)
    if not 0 <= n < R:
        fail(f"{where}: {n} is not in [0, r)")
    return str(n)


def is_larger(y):
    """Whether y is the larger of y and p - y, the compressed sign bit."""
    return 2 * y > P


def g1_compressed(point, where):
    x, y, z = point
    if int(z) == 0:
        return f'#"{"c0" + "00" * 47}"'
    if int(z) != 1:
        fail(f"{where}: expected affine coordinates (z = 1), got z = {z}")
    fp_hex(y, where)
    return compressed(fp_hex(x, where), is_larger(int(y)))


def g2_compressed(point, where):
    """x's c1, then its c0. The sign is c1's, or c0's when c1 is 0."""
    (x0, x1), (y0, y1), (z0, z1) = point
    if (int(z0), int(z1)) == (0, 0):
        return f'#"{"c0" + "00" * 95}"'
    if (int(z0), int(z1)) != (1, 0):
        fail(f"{where}: expected affine coordinates (z = 1), got z = {point[2]}")
    fp_hex(y0, where)
    fp_hex(y1, where)
    return compressed(
        fp_hex(x1, where) + fp_hex(x0, where), is_larger(int(y1) or int(y0))
    )


def compressed(x_hex, larger):
    flags = 0x80 | (0x20 if larger else 0)
    return f'#"{int(x_hex[:2], 16) | flags:02x}{x_hex[2:]}"'


def load(path, protocol):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        if data.get("protocol") != protocol:
            fail(f"{path}: protocol is {data.get('protocol')!r}, not {protocol!r}")
        if data.get("curve") != "bls12381":
            fail(f"{path}: curve is {data.get('curve')!r}, not 'bls12381'")
    return data


def const(name, type_, fields):
    body = ",\n".join(f"    {field}: {value}" for field, value in fields)
    return f"pub const {name}: {type_} =\n  {type_} {{\n{body},\n  }}\n"


def inputs_const(inputs, name):
    values = ", ".join(scalar(x, "public input") for x in inputs)
    return f"pub const {name}: List<Int> = [{values}]\n"
