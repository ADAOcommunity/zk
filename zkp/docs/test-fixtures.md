# Test fixtures

Where the Groth16 and PLONK test vectors came from, and how to make more. The Bulletproofs tests need none: they build every proof with the module's own prover.

## Groth16

Used by `lib/tests/groth_tests.ak` and `lib/tests/groth_props.ak`.

**Source.** The verification key and both proofs are copied from the tests in Modulo-P's [ak-381](https://github.com/Modulo-P/ak-381), the Groth16 library this verifier is based on: `lib/ak-381/groth16.ak` at commit [`d1325ba`](https://github.com/Modulo-P/ak-381/tree/d1325ba5ea88), tests `groth_verify_pass_1`, `groth_verify_fail_1` and `groth_verify_pass_2`.

**Circuit.** ak-381's [`circuits/3_fac.circom`](https://github.com/Modulo-P/ak-381/blob/d1325ba5ea88/circuits/3_fac.circom) (circom 2.1.5, compiled for BLS12-381) computes `x4 = x1 · x2 · x3`, with `x1` a public input, `x2` and `x3` private, and the output `x4` public. SnarkJS lists outputs before inputs, so each test's public values are `[x4, x1]`.

| Test | Public values | Private inputs | Proof |
|---|---|---|---|
| `groth_verify_pass_1` | `[561, 3]` | `x2 = 11`, `x3 = 17` (ak-381's `3_fac/input.json`) | ak-381's `3_fac/proof.json` |
| `groth_verify_fail_1` | `[561, 3]` | | the same proof with `a` and `c` swapped, which must fail |
| `groth_verify_pass_2` | `[8827, 7]` | not recorded; `x2 · x3 = 1261`, for example 13 and 97 | a second proof under the same key |

The key is ak-381's `3_fac/verification_key.json`. Compressing the coordinates in that file and in `3_fac/proof.json` as described below gives exactly the bytes in `groth_verify_pass_1`, for all seven key points (`alpha`, `beta`, `gamma`, `delta` and the three `vkIC` entries) and all three proof points.

**Setup.** ak-381's [`groth16.sh`](https://github.com/Modulo-P/ak-381/blob/d1325ba5ea88/groth16.sh) runs a powers-of-tau ceremony on `bls12-381` at power 15 (two contributions and a beacon), then `snarkjs groth16 setup` with two phase-2 contributions and a beacon. Its final proving key is committed as `3_fac/3_fac_final.zkey`, so anyone can make more proofs for this circuit. The ceremony was run by ak-381's authors, so the key is fit for tests only. ak-381 doesn't record the SnarkJS version.

**Converting SnarkJS output.** SnarkJS writes each point as decimal coordinates: `[x, y, "1"]` for G1, and pairs `[c0, c1]` for each G2 coordinate. `CompressedVK` and `CompressedProof` take the ZCash compressed encoding that the `bls12_381_g1_uncompress` and `bls12_381_g2_uncompress` builtins read:

- **G1:** `x` as 48 big-endian bytes, with the first byte's top bit (`0x80`) set to mark it compressed, and `0x20` set too when `y` is the larger of `y` and `p - y`.
- **G2:** `x`'s `c1`, then its `c0`, 48 big-endian bytes each, with the same flags on the first byte. Here `y` counts as the larger when its `c1` is larger than `p - c1`, or when `c1` is 0 and its `c0` is larger than `p - c0`.
- **The point at infinity:** SnarkJS writes it with a last coordinate of 0 (`["0", "1", "0"]` for G1). It encodes as `0xc0` (the compressed and infinity flags) followed by zeros: 47 zero bytes for G1, 95 for G2. Groth16 keys rarely contain one, but PLONK keys can; the PLONK fixture's `q_r` and `q_c` are at infinity.

The fields map as `vk_alpha_1` → `alpha`, `vk_beta_2` → `beta`, `vk_gamma_2` → `gamma`, `vk_delta_2` → `delta`, `IC` → `vkIC` (same order), and `pi_a`, `pi_b`, `pi_c` → `a`, `b`, `c`. The values in `public.json` are the public inputs, as `Int`s in the same order. ak-381's [`conversion/index.js`](https://github.com/Modulo-P/ak-381/blob/d1325ba5ea88/conversion/index.js) does this conversion.

**Making another proof for the same key.** In an ak-381 checkout, these commands should compile the circuit and prove it with the committed key. They follow ak-381's `groth16.sh` but haven't been run for this library:

```sh
mkdir -p build
circom circuits/3_fac.circom --r1cs --wasm -p bls12381 -o build/
echo '{"x1": 7, "x2": 13, "x3": 97}' > build/input.json
node build/3_fac_js/generate_witness.js build/3_fac_js/3_fac.wasm build/input.json build/witness.wtns
snarkjs groth16 prove 3_fac/3_fac_final.zkey build/witness.wtns build/proof.json build/public.json
snarkjs groth16 verify 3_fac/verification_key.json build/public.json build/proof.json
```

Groth16 proofs are randomized, so a new proof has different bytes from the tests' even for the same inputs; it should still verify against the same key. A worked example with your own circuit, and a converter in this repo, are [#31](https://github.com/ADAOcommunity/zk/issues/31).

## PLONK

Used by `lib/tests/plonk_tests.ak`, `lib/tests/plonk_props.ak` and `lib/tests/point_tests.ak`.

**Source: not recorded.** The fixture arrived in commit `cdfbae7` (July 2026), in the change that moved the transcript from Blake2b-224 to Keccak-256, and nothing in the repo names its circuit, prover or setup. What the fixture itself shows:

- 2 public inputs, `[63, 7]`, and `power = 3`, so an 8-point evaluation domain; coset generators `k1 = 2` and `k2 = 3`; selectors `q_r` and `q_c` are the point at infinity.
- Its transcript hashes compressed points with Keccak-256, so stock SnarkJS didn't make it. No released prover is known to make proofs in that format ([PLONK report §4](./plonk-implementation-report.md#4-protocol-walkthrough), [#30](https://github.com/ADAOcommunity/zk/issues/30)).

So the PLONK fixture can't be regenerated or extended. Once #30 settles the transcript, it should be replaced by one made from a recorded circuit with a named prover, as part of [#31](https://github.com/ADAOcommunity/zk/issues/31).
