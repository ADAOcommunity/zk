#!/usr/bin/env python3
r"""Write SnarkJS PLONK output as Aiken constants for this library.

Reads any of SnarkJS's `verification_key.json`, `proof.json` and
`public.json` for a PLONK proof on BLS12-381, and prints a constant for
each: a `PlonkPreInputs` (plonk/preinputs), a `PlonkProof` (plonk/proofs) and
a `List<Int>` of public inputs. Each point becomes a `G1Affine` or
`G2Affine` (common/blst_affine) with 48-byte big-endian coordinates, so the
verifier can hash it uncompressed, as SnarkJS's transcript does.

    python scripts/plonk_snarkjs_to_aiken.py \
        --vk verification_key.json --proof proof.json --public public.json

Paste the output into an Aiken file, add these imports (leave out any the
constants don't use), and run `aiken fmt`:

    use common/blst_affine.{G1Infinity, G1Point, G2Point}
    use plonk/preinputs.{PlonkPreInputs}
    use plonk/proofs.{PlonkProof}

With `--compressed`, the types are `CompressedPlonkPreInputs` and
`CompressedPlonkProof` (plonk/compressed), with each point in its compressed
ZCash encoding, and the import is:

    use plonk/compressed.{CompressedPlonkPreInputs, CompressedPlonkProof}

That changes how the points are written, not what the prover hashed. Use it only
for a prover whose transcript hashes compressed points, which stock SnarkJS's
doesn't (docs/test-fixtures.md names one).

The output is Aiken source, for a validator's key and for tests. It isn't a
redeemer: docs/usage.md gives a `PlonkProof`'s `Data` layout, for off-chain
code that submits one. Only the standard library is used.
"""

import argparse

from snarkjs_common import (
    const,
    fail,
    fp_hex,
    g1_compressed,
    g2_compressed,
    inputs_const,
    load,
    scalar,
)


def g1(point, where):
    """SnarkJS writes G1 points as [x, y, z]: z is 1, or 0 at infinity."""
    x, y, z = point
    if int(z) == 0:
        return "G1Infinity"
    if int(z) != 1:
        fail(f"{where}: expected affine coordinates (z = 1), got z = {z}")
    return f'G1Point {{ x: #"{fp_hex(x, where)}", y: #"{fp_hex(y, where)}" }}'


def g2(point, where):
    """SnarkJS writes G2 points as [[x0, x1], [y0, y1], [z0, z1]], each
    coordinate c0 + c1 * u. G2Affine takes them in the same order."""
    (x0, x1), (y0, y1), (z0, z1) = point
    if (int(z0), int(z1)) == (0, 0):
        return "G2Infinity"
    if (int(z0), int(z1)) != (1, 0):
        fail(f"{where}: expected affine coordinates (z = 1), got z = {point[2]}")
    return (
        f'G2Point {{ x: (#"{fp_hex(x0, where)}", #"{fp_hex(x1, where)}"), '
        f'y: (#"{fp_hex(y0, where)}", #"{fp_hex(y1, where)}") }}'
    )


def vk_const(vk, name, compress):
    to_g1, to_g2 = (g1_compressed, g2_compressed) if compress else (g1, g2)
    fields = [
        ("n_public", str(int(vk["nPublic"]))),
        ("power", str(int(vk["power"]))),
        ("k1", scalar(vk["k1"], "k1")),
        ("k2", scalar(vk["k2"], "k2")),
    ]
    for field, key in [
        ("q_m", "Qm"),
        ("q_l", "Ql"),
        ("q_r", "Qr"),
        ("q_o", "Qo"),
        ("q_c", "Qc"),
        ("s_sig1", "S1"),
        ("s_sig2", "S2"),
        ("s_sig3", "S3"),
    ]:
        fields.append((field, to_g1(vk[key], key)))
    fields.append(("x2", to_g2(vk["X_2"], "X_2")))
    fields.append(("w", scalar(vk["w"], "w")))
    return const(name, type_name("PlonkPreInputs", compress), fields)


def proof_const(proof, name, compress):
    to_g1 = g1_compressed if compress else g1
    fields = []
    for field, key in [
        ("commitment_a", "A"),
        ("commitment_b", "B"),
        ("commitment_c", "C"),
        ("commitment_z", "Z"),
        ("t_low", "T1"),
        ("t_mid", "T2"),
        ("t_high", "T3"),
        ("w_omega", "Wxi"),
        ("w_omega_zeta", "Wxiw"),
    ]:
        fields.append((field, to_g1(proof[key], key)))
    for field, key in [
        ("a_eval", "eval_a"),
        ("b_eval", "eval_b"),
        ("c_eval", "eval_c"),
        ("s_sig1_p", "eval_s1"),
        ("s_sig2_p", "eval_s2"),
        ("z_omega", "eval_zw"),
    ]:
        fields.append((field, scalar(proof[key], key)))
    return const(name, type_name("PlonkProof", compress), fields)


def type_name(name, compress):
    return "Compressed" + name if compress else name


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--vk", help="SnarkJS verification_key.json")
    parser.add_argument("--proof", help="SnarkJS proof.json")
    parser.add_argument("--public", help="SnarkJS public.json")
    parser.add_argument(
        "--compressed",
        action="store_true",
        help="write points compressed, for a prover that hashes them that way",
    )
    parser.add_argument(
        "--vk-name",
        default="plonk_vkey",
        help="name of the key constant (default: %(default)s)",
    )
    parser.add_argument(
        "--proof-name",
        default="plonk_proof",
        help="name of the proof constant (default: %(default)s)",
    )
    parser.add_argument(
        "--public-name",
        default="plonk_pub_inputs",
        help="name of the public inputs constant (default: %(default)s)",
    )
    args = parser.parse_args()
    if not (args.vk or args.proof or args.public):
        parser.error("give at least one of --vk, --proof, --public")

    out = []
    if args.vk:
        out.append(vk_const(load(args.vk, "plonk"), args.vk_name, args.compressed))
    if args.proof:
        proof = load(args.proof, "plonk")
        out.append(proof_const(proof, args.proof_name, args.compressed))
    if args.public:
        out.append(inputs_const(load(args.public, None), args.public_name))
    print("\n".join(out), end="")


if __name__ == "__main__":
    main()
