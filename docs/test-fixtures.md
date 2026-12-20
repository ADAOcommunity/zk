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
- **The point at infinity:** SnarkJS writes it with a last coordinate of 0 (`["0", "1", "0"]` for G1). It encodes as `0xc0` (the compressed and infinity flags) followed by zeros: 47 zero bytes for G1, 95 for G2. Groth16 keys rarely contain one.

The fields map as `vk_alpha_1` → `alpha`, `vk_beta_2` → `beta`, `vk_gamma_2` → `gamma`, `vk_delta_2` → `delta`, `IC` → `vkIC` (same order), and `pi_a`, `pi_b`, `pi_c` → `a`, `b`, `c`. The values in `public.json` are the public inputs, as `Int`s in the same order. ak-381's [`conversion/index.js`](https://github.com/Modulo-P/ak-381/blob/d1325ba5ea88/conversion/index.js) does this conversion.

**Making another proof for the same key.** In an ak-381 checkout at the commit above, with SnarkJS 0.8.0 and circom 2.2.3, these commands compile the circuit, prove it with the committed key, and convert the key and proof:

```sh
mkdir -p build
circom circuits/3_fac.circom --r1cs --wasm -p bls12381 -o build/
echo '{"x1": 7, "x2": 13, "x3": 97}' > build/input.json
node build/3_fac_js/generate_witness.js build/3_fac_js/3_fac.wasm build/input.json build/witness.wtns
snarkjs groth16 prove 3_fac/3_fac_final.zkey build/witness.wtns build/proof.json build/public.json
snarkjs groth16 verify 3_fac/verification_key.json build/public.json build/proof.json
npm install --prefix conversion
cp 3_fac/verification_key.json build/
bash convert.sh build
```

The last command prints the key and the proof as hex, ready for `CompressedVK` and `CompressedProof`. ak-381 labels them "Uncompressed", but they are the compressed bytes.

These commands were run for this page. The committed proving key holds the key the tests use, and the new proof, for public values `[8827, 7]`, verified in SnarkJS and with this library's `verify_compressed`. Groth16 proofs are randomized, so a new proof has different bytes from the tests' even for the same inputs. A worked example with your own circuit, and a converter in this repo, are [#31](https://github.com/ADAOcommunity/zk/issues/31).

## PLONK

Used by `lib/tests/plonk_tests.ak`, `lib/tests/plonk_props.ak` and `lib/tests/point_tests.ak`. The [compressed-point fixture](#plonk-compressed-points) is a separate one.

**Source.** Everything is in [`fixtures/plonk/`](../fixtures/plonk): the circuit, its input, SnarkJS's `verification_key.json`, `proof.json` and `public.json`, and the proving key `multiplier.zkey`. They were made with stock SnarkJS 0.8.0 and circom 2.2.3, and `snarkjs plonk verify` accepts the proof.

**Circuit.** `multiplier.circom` computes `c = a · b`, with `a` private, `b` a public input and the output `c` public. SnarkJS lists outputs before inputs, so the public values are `[c, b]`. With `a = 9` and `b = 7` (`input.json`) they are `[63, 7]`. The key has `power = 3`, so an 8-point evaluation domain, coset generators `k1 = 2` and `k2 = 3`, and its selectors `q_r` and `q_c` are zero polynomials, so their commitments are the point at infinity.

**Setup.** A one-party powers-of-tau ceremony on `bls12381` at power 8, then `snarkjs plonk setup`. The ceremony had a single contributor, so the key is fit for tests only.

**Converting SnarkJS output.** [`scripts/plonk_snarkjs_to_aiken.py`](../scripts/plonk_snarkjs_to_aiken.py) prints the key, a proof and its public inputs as Aiken constants, which is how the tests' constants were made:

```sh
python scripts/plonk_snarkjs_to_aiken.py --vk fixtures/plonk/verification_key.json \
  --proof fixtures/plonk/proof.json --public fixtures/plonk/public.json \
  --vk-name test_plonk_vkey --proof-name test_plonk_proof --public-name test_plonk_pub_inputs
```

Unlike Groth16's, the PLONK types take points uncompressed: SnarkJS's `[x, y, "1"]` becomes `G1Point { x, y }` with each coordinate as 48 big-endian bytes, a G2 point's coordinates stay in SnarkJS's `[c0, c1]` order, and `[.., .., "0"]` becomes `G1Infinity`. The script checks that every coordinate is below `p` and every evaluation below `r`.

**Making another proof for the same key.** From `fixtures/plonk/`, with SnarkJS 0.8.0 and circom 2.2.3:

```sh
mkdir -p build
circom multiplier.circom --r1cs --wasm -p bls12381 -o build
echo '{"a": "13", "b": "5"}' > build/input.json
snarkjs plonk fullprove build/input.json build/multiplier_js/multiplier.wasm multiplier.zkey build/proof.json build/public.json
snarkjs plonk verify verification_key.json build/public.json build/proof.json
python ../../scripts/plonk_snarkjs_to_aiken.py --proof build/proof.json --public build/public.json
```

These commands were run for this page: circom rebuilt the same `multiplier.r1cs` the key was made from, and the new proof, for public values `[65, 5]`, verified in SnarkJS and with this library. PLONK proofs are randomized, so a new proof has different bytes even for the same inputs.

**Making a new key.** The same ceremony, which gives a different key and needs the tests' constants regenerated:

```sh
snarkjs powersoftau new bls12381 8 pot_0000.ptau
snarkjs powersoftau contribute pot_0000.ptau pot_0001.ptau --name="test only" -e="some random text"
snarkjs powersoftau prepare phase2 pot_0001.ptau pot_final.ptau
snarkjs plonk setup build/multiplier.r1cs pot_final.ptau multiplier.zkey
snarkjs zkey export verificationkey multiplier.zkey verification_key.json
```

**Checking the challenges.** `snarkjs plonk verify verification_key.json public.json proof.json -v` prints the challenges SnarkJS derives. `test_challenges_match_snarkjs` compares all six with this library's.

## PLONK, compressed points

Used by `lib/tests/plonk_compressed_tests.ak`.

**Source:** made for this library in July 2026 (commit `cdfbae7`) with the first version of perturbing's SnarkJS fork, [`snarkjs-cardano` at `5e84e29`](https://github.com/perturbing/snarkjs-cardano/tree/5e84e29) (October 2023). Its transcript hashes compressed points with Keccak-256, where stock SnarkJS hashes uncompressed ones. Since May 2024 the fork has used Blake2b-224 instead, so only its earlier commits make proofs for this path.

- **Public inputs:** `[63, 7]`, with `power = 3`, so an 8-point evaluation domain, and coset generators `k1 = 2` and `k2 = 3`.
- **Circuit:** the file isn't in this repo. The key has `q_o = -q_m`, and `q_r` and `q_c` at infinity, which is what a single `c = a · b` constraint gives; the public inputs fit that, as 63 = 7 · 9.
- **Setup:** the proving key isn't here either, so another proof needs a new key. Make one with the commands under [PLONK](#plonk) and the fork's `snarkjs` in place of the stock one. That hasn't been run for this page.

It replaced the proof and key from perturbing's [`plutus-plonk-example`](https://github.com/perturbing/plutus-plonk-example/tree/ee78f4a/test-vectors), which the library was tested with while its transcript used Blake2b-224.

The test constants are that proof's affine coordinates compressed as [Groth16](#groth16) describes.
