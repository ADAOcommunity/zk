#!/usr/bin/env python3
r"""Write SnarkJS Groth16 output as Aiken constants for this library.

Reads any of SnarkJS's `verification_key.json`, `proof.json` and
`public.json` for a Groth16 proof on BLS12-381, and prints a constant for
each: a `CompressedVK`, a `CompressedProof` (both groth/groth) and a
`List<Int>` of public inputs. Each point is written in the compressed ZCash
encoding that Plutus's BLS12-381 builtins read: 48 bytes for G1, 96 for G2.

    python scripts/groth16_snarkjs_to_aiken.py \
        --vk verification_key.json --proof proof.json --public public.json

Paste the output into an Aiken file, add this import (leave out either type if
the constants don't use it), and run `aiken fmt`:

    use groth/groth.{CompressedProof, CompressedVK}

The output is Aiken source, for a validator's key and for tests. It isn't a
redeemer: off-chain code encodes a proof as `Data` itself (docs/usage.md).
"""

import argparse

from snarkjs_common import (
    const,
    fail,
    g1_compressed,
    g2_compressed,
    inputs_const,
    load,
)


def vk_const(vk, name):
    points = vk["IC"]
    if len(points) != int(vk["nPublic"]) + 1:
        fail(f"IC has {len(points)} points, not nPublic + 1 = {int(vk['nPublic']) + 1}")
    ic = ", ".join(g1_compressed(point, f"IC[{i}]") for i, point in enumerate(points))
    fields = [
        ("alpha", g1_compressed(vk["vk_alpha_1"], "vk_alpha_1")),
        ("beta", g2_compressed(vk["vk_beta_2"], "vk_beta_2")),
        ("gamma", g2_compressed(vk["vk_gamma_2"], "vk_gamma_2")),
        ("delta", g2_compressed(vk["vk_delta_2"], "vk_delta_2")),
        ("vkIC", f"[{ic}]"),
    ]
    return const(name, "CompressedVK", fields)


def proof_const(proof, name):
    fields = [
        ("a", g1_compressed(proof["pi_a"], "pi_a")),
        ("b", g2_compressed(proof["pi_b"], "pi_b")),
        ("c", g1_compressed(proof["pi_c"], "pi_c")),
    ]
    return const(name, "CompressedProof", fields)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--vk", help="SnarkJS verification_key.json")
    parser.add_argument("--proof", help="SnarkJS proof.json")
    parser.add_argument("--public", help="SnarkJS public.json")
    parser.add_argument(
        "--vk-name",
        default="groth16_vkey",
        help="name of the key constant (default: %(default)s)",
    )
    parser.add_argument(
        "--proof-name",
        default="groth16_proof",
        help="name of the proof constant (default: %(default)s)",
    )
    parser.add_argument(
        "--public-name",
        default="groth16_pub_inputs",
        help="name of the public inputs constant (default: %(default)s)",
    )
    args = parser.parse_args()
    if not (args.vk or args.proof or args.public):
        parser.error("give at least one of --vk, --proof, --public")

    out = []
    if args.vk:
        out.append(vk_const(load(args.vk, "groth16"), args.vk_name))
    if args.proof:
        out.append(proof_const(load(args.proof, "groth16"), args.proof_name))
    if args.public:
        out.append(inputs_const(load(args.public, None), args.public_name))
    print("\n".join(out), end="")


if __name__ == "__main__":
    main()
