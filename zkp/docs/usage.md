# Using the library

How to add the verifiers to an Aiken project, call each one from a validator, and what to check when something fails. The [README](../../README.md#getting-started) has the short version.

- [Install](#install)
- [Verification keys](#verification-keys)
- [Groth16](#groth16)
- [PLONK](#plonk)
- [Bulletproofs](#bulletproofs)
- [Costs](#costs)
- [Reference](#reference)
- [Troubleshooting](#troubleshooting)

## Install

Use Aiken v1.1.21, the version CI pins, with Plutus V3 and `aiken-lang/stdlib` 3.0.0.

**A dependency entry doesn't work yet.** Aiken fetches a GitHub package and reads its modules from `lib/` at the repo root, but this package lives in `zkp/`. With this repo under `[[dependencies]]`, `aiken check` fetches it and then reports `unknown module 'groth/groth'`.

**Copy the modules instead.** From a checkout of this repo, copy the four library folders into your project's `lib/`:

```sh
cp -r zkp/lib/groth zkp/lib/plonk zkp/lib/bullet zkp/lib/common <your-project>/lib/
```

Then make sure your `aiken.toml` has the standard library:

```toml
[[dependencies]]
name = "aiken-lang/stdlib"
version = "3.0.0"
source = "github"
```

Copy only the verifiers you use plus `common/`, which all three import. Don't copy `zkp/lib/tests/`, which needs `aiken-lang/fuzz` and only holds this repo's tests. The module names (`groth/groth`, `common/inputs` and so on) become part of your project, so rename one of your own folders if it clashes. The library is Apache-2.0; keep the `LICENSE`.

## Verification keys

A verifier is only as good as the key it checks against: anyone who chooses the key can make a "valid" proof of anything.

- **Groth16 and PLONK:** the key comes from your trusted setup (for SnarkJS, `snarkjs zkey export verificationkey`). Put it in the validator as a constant, as in the examples below. It is then part of the script, so the script's hash pins it. Never take the key from a redeemer. If a key has to come from a datum (one validator for many circuits, say), check it against a hash fixed in the validator first; the library has no helper for that yet, and the Groth16 decoder doesn't reject identity points in a key ([#33](https://github.com/ADAOcommunity/zk/issues/33)).
- **Bulletproofs:** there is no setup ceremony. Call `setup(n)` in the validator with a fixed `n`, never one read from the transaction. The key type is opaque, so Aiken won't let it come from a redeemer, datum or parameter at all.

## Groth16

`verify_compressed(vk, proof, public_inputs)` in `groth/groth` takes the key and proof as compressed bytes and the public inputs as integers:

```aiken
use cardano/transaction.{OutputReference, Transaction}
use groth/groth.{CompressedProof, CompressedVK, verify_compressed}

// Your circuit's verification key, as compressed points.
const vk: CompressedVK =
  CompressedVK {
    alpha: #"8e3d…",
    beta: #"8cd6…",
    gamma: #"93e0…",
    delta: #"9382…",
    vkIC: [#"b581…", #"a41a…", #"8e02…"],
  }

pub type GrothRedeemer {
  public_inputs: List<Int>,
  proof: CompressedProof,
}

validator groth_gate {
  spend(
    _datum: Option<Data>,
    redeemer: GrothRedeemer,
    _own_ref: OutputReference,
    _self: Transaction,
  ) {
    verify_compressed(vk, redeemer.proof, redeemer.public_inputs)
  }

  else(_) {
    fail
  }
}
```

With the full key from the tests, this validator compiles to 3,420 bytes. A real one would also check what the public inputs mean for the transaction, for example that an input equals a value in the datum.

- `alpha` is a 48-byte G1 point; `beta`, `gamma` and `delta` are 96-byte G2 points; `vkIC` holds one 48-byte G1 point per public input plus one, `IC_0` first. In the proof, `a` and `c` are G1 and `b` is G2.
- Points use the ZCash compressed encoding. SnarkJS writes decimal coordinates, so they need converting; [`test-fixtures.md`](./test-fixtures.md#groth16) gives the encoding and the field names to map.
- Public inputs go in SnarkJS's `public.json` order: the circuit's outputs, then its public inputs. There must be exactly one per `vkIC` entry after the first, each in `[0, r)`, where `r` is the order of the scalar field, or `verify_compressed` returns `False`.

## PLONK

Read this before choosing PLONK: **stock SnarkJS PLONK proofs don't verify with this library** ([#30](https://github.com/ADAOcommunity/zk/issues/30)), and no released prover is known to make proofs it accepts. Each public input also costs a lot (see [Costs](#costs)).

The flow is three calls: `plonk_prepare_preinputs` decompresses the key, `plonk_prepare_proof` decompresses the proof and works out its Lagrange inverses, and `verify_plonk` checks it.

```aiken
use aiken/crypto/bls12_381/scalar
use cardano/transaction.{OutputReference, Transaction}
use plonk/preinputs.{PlonkPreInputs, plonk_prepare_preinputs}
use plonk/proofs.{PlonkProof, plonk_prepare_proof}
use plonk/verifier.{verify_plonk}

// Your circuit's verification key, as compressed points.
const vk_bytes: PlonkPreInputs =
  PlonkPreInputs {
    power: 3,
    k1: scalar.from_int(2),
    k2: scalar.from_int(3),
    q_m: #"…",
    q_l: #"…",
    q_r: #"…",
    q_o: #"…",
    q_c: #"…",
    s_sig1: #"…",
    s_sig2: #"…",
    s_sig3: #"…",
    x2: #"…",
  }

// The domain generator and the number of public inputs (SnarkJS's `w` and `nPublic`).
const w: Int =
  28761180743467419819834788392525162889723178799021384024940474588120723734663

const n_public: Int = 2

pub type PlonkRedeemer {
  public_inputs: List<Int>,
  proof: PlonkProof,
}

validator plonk_gate {
  spend(
    _datum: Option<Data>,
    redeemer: PlonkRedeemer,
    _own_ref: OutputReference,
    _self: Transaction,
  ) {
    let vk = plonk_prepare_preinputs(vk_bytes, scalar.from_int(w), n_public)
    let proof = plonk_prepare_proof(vk, redeemer.public_inputs, redeemer.proof)
    verify_plonk(vk, redeemer.public_inputs, proof)
  }

  else(_) {
    fail
  }
}
```

With the key from the tests, this compiles to 11,382 bytes.

- Keep the key as compressed bytes and prepare it in the validator, as above. A validator holding the prepared key as a constant (`const vk = prepare_affine_vkey(...)`) compiled to 24,972 bytes, over the 16,384-byte transaction limit.
- The fields map from SnarkJS's PLONK `verification_key.json` as `Qm`, `Ql`, `Qr`, `Qo`, `Qc` → `q_m` … `q_c`, `S1`, `S2`, `S3` → `s_sig1` … `s_sig3`, and `X_2` → `x2`, with `power`, `k1`, `k2`, `w` and `nPublic` as named. G1 points are 48 bytes and `x2` is 96 bytes, in the same encoding as Groth16's.
- `PlonkProof` takes the nine commitments as compressed G1 bytes and the six evaluations (`a_eval`, `b_eval`, `c_eval`, `s_sig1_p`, `s_sig2_p`, `z_omega`) as integers in `[0, r)`.

## Bulletproofs

`verify(vk, commitment, proof)` in `bullet/bullet` checks that a Pedersen commitment `V = value · g + gamma · h` hides a value in `[0, 2^n)`, without revealing the value:

```aiken
use aiken/crypto/bls12_381/g1
use bullet/bullet.{CompressedBulletproofProof, setup, uncompress_proof, verify}
use cardano/transaction.{OutputReference, Transaction}

validator range_gate {
  spend(
    datum: Option<ByteArray>,
    redeemer: CompressedBulletproofProof,
    _own_ref: OutputReference,
    _self: Transaction,
  ) {
    expect Some(commitment) = datum
    verify(setup(8), g1.decompress(commitment), uncompress_proof(redeemer))
  }

  else(_) {
    fail
  }
}
```

This compiles to 2,888 bytes. Calling `setup(8)` costs about 2B CPU, but holding its result as a constant made a validator of 22,647 bytes, over the transaction limit.

- The commitment here is a 48-byte compressed G1 point in the datum. Why the validator should trust that commitment (who wrote the datum, or how it was computed) is up to your application.
- The library's prover, `generate_proof`, is written in Aiken, and there is no prover in another language yet. It needs every blinding factor from the caller, and they must be truly random: anyone who can guess them can read the value ([Bulletproofs report](./bulletproofs-implementation-report.md) §8).
- `setup` accepts `n` from 1 to 64, but cost has only been measured at `n = 8` here ([#38](https://github.com/ADAOcommunity/zk/issues/38)).

## Costs

A transaction's scripts together may use at most 14M memory units and 10B CPU units, and a transaction may be at most 16,384 bytes. Figures measured with Aiken v1.1.21, for the verifier calls alone:

| Verifier | What runs | Memory | CPU |
|---|---|---|---|
| Groth16, 2 public inputs | `verify_compressed` | 89.6K | 2.80B |
| PLONK, 2 public inputs | the three calls in the example above | 4.55M | 7.93B |
| PLONK, each further input | | +1.9M | +0.61B |
| Bulletproofs, `n = 8` | `setup(8)` and `verify` | 3.16M | 7.81B |

PLONK therefore fits a transaction only up to about 5 public inputs. Decoding the Bulletproofs proof and commitment from a redeemer and datum adds about 0.23M memory and 0.28B CPU. The implementation reports have the breakdowns: [Groth16](./groth16-implementation-report.md), [PLONK](./plonk-implementation-report.md) §7, [Bulletproofs](./bulletproofs-implementation-report.md).

## Reference

Every public function and type a validator would use. Decoders **fail** (an error, which fails the transaction) on bad encodings; verifiers **return `False`** for proofs that don't check out. Either way the transaction is rejected.

### `groth/groth`

| Name | Takes | Does |
|---|---|---|
| `CompressedVK` | `alpha`, `beta`, `gamma`, `delta`, `vkIC: List<ByteArray>` | The key as compressed points (see [Groth16](#groth16)). Can be decoded from `Data`. |
| `CompressedProof` | `a`, `b`, `c` | The proof as compressed points. Can be decoded from `Data`. |
| `verify_compressed` | `vk: CompressedVK`, `proof: CompressedProof`, `inputs: List<Int>` | Decompresses both, then `verify`. Fails if a point doesn't decompress. |
| `verify` | `vk: VerifierKey`, `proof: Proof`, `inputs: List<Int>` | `False` unless there is one input per `vkIC` entry after the first, each in `[0, r)`, and the pairing check holds. Fails if `vkIC` is empty. |
| `uncompress_vk`, `uncompress_proof` | the compressed type | Decompress to `VerifierKey` and `Proof`, whose points can't come from `Data`. Fail on an invalid point. |
| `derive` | `vk_ic: List<G1Element>`, `public: List<Int>`, `result: G1Element` | Returns `result + Σ inputᵢ · ICᵢ`. Fails if the two lists differ in length. |
| `pairing_check` | `a`, `b`, `c`, `delta`, `alpha`, `beta`, `k`, `gamma` | The pairing equation alone, with no input checks. |

### `plonk/preinputs`, `plonk/proofs`, `plonk/verifier`

| Name | Takes | Does |
|---|---|---|
| `PlonkPreInputs` | `power`, `k1`, `k2`, `q_m` … `q_c`, `s_sig1` … `s_sig3`, `x2` | The key as compressed points (see [PLONK](#plonk)). |
| `plonk_prepare_preinputs` | `inputs: PlonkPreInputs`, `generator: State<Scalar>`, `n_public: Int` | Decompresses the key and builds the evaluation domain. Fails on an invalid point. |
| `PlonkProof` | nine commitments as `ByteArray`, six evaluations as `Int` | The proof as plain data. Can be decoded from `Data`. |
| `plonk_prepare_proof` | `preinputs`, `pub_inputs: List<Int>`, `proof: PlonkProof` | Decompresses the proof and computes its Lagrange inverses. Fails on an invalid point or an evaluation outside `[0, r)`. |
| `verify_plonk` | `preinputs`, `pub_inputs: List<Int>`, `proof: PreparedPlonkProof` | `False` unless there are exactly `n_public` inputs, each in `[0, r)`, one Lagrange inverse per generator (`max(1, n_public)` of them), and the pairing check holds. |

`plonk/raw_affine` has the same entry points for keys and proofs given as affine coordinates (`AffineVerificationKey`, `AffineProof`, `prepare_affine_vkey`, `prepare_affine_proof`, using `common/blst_affine`'s `G1Point` and `G2Point`). The tests use them; a validator is better off with compressed bytes, which are smaller and cheaper.

### `bullet/bullet`

| Name | Takes | Does |
|---|---|---|
| `setup` | `n: Int` | The generators for `n`-bit range proofs, as an opaque `BulletproofVerificationKey`. Fails unless `1 <= n <= 64`. |
| `verify` | `vk`, `v_commit: G1Element`, `proof: BulletproofProof` | `True` when `v_commit` hides a value in `[0, 2^n)`. `False` if the proof's vectors aren't `n` long or the proof doesn't check out. |
| `CompressedBulletproofProof` | `a`, `s`, `t1`, `t2` as `ByteArray`; `tau_x`, `mu` as `Int`; `l_vec`, `r_vec` as `List<Int>` (`n` entries each) | The proof as plain data. Can be decoded from `Data`. |
| `uncompress_proof`, `compress_proof` | the proof | Convert between the two forms. `uncompress_proof` fails on an invalid point or a scalar outside `[0, r)`. |
| `commit_value` | `vk`, `value: Int`, `gamma: State<Scalar>` | Returns `value · g + gamma · h`. Fails unless `0 <= value < r`. |
| `generate_proof` | `vk`, `value: Int`, `gamma`, `blinding: ProofBlinding` | The reference prover. Fails unless `0 <= value < 2^n`. |

### `common/*`

Shared helpers the verifiers call, which a validator rarely needs: `check_public_inputs` and `scalar_in_field` (`common/inputs`, the count and range checks), `g1_affine_compress`, `g2_affine_compress`, `g1_affine_valid`, `g2_affine_valid` and `g1_on_curve` (`common/blst_affine`), and the BLS12-381 constants, `concat_and_keccak_256`, `scalar_sum` and `g1_sum` (`common/common`).

## Troubleshooting

**`unknown module 'groth/groth'` (or another of this library's modules).** The repo was added as a dependency, which doesn't work yet; copy the modules instead ([Install](#install)).

**The transaction is over budget.** Check the [Costs](#costs): PLONK grows by about 0.61B CPU per public input, and Bulletproofs hasn't been measured past `n = 8` here; one respondent to the developer feedback measured 9.25B CPU at `n = 16` and 16.41B at `n = 32` ([#38](https://github.com/ADAOcommunity/zk/issues/38)). The limits cover every script in the transaction together.

**The script is too large.** A key held as a prepared constant makes the script grow past the 16,384-byte limit: keep PLONK keys as compressed bytes and call `setup` in the validator for Bulletproofs ([PLONK](#plonk), [Bulletproofs](#bulletproofs)).

**A point fails to decompress.** It isn't in the ZCash compressed encoding. Usual causes: SnarkJS's decimal coordinates passed straight in, an uncompressed point, a missing flag bit, or a G2 point with `c0` before `c1`. [`test-fixtures.md`](./test-fixtures.md#groth16) gives the encoding.

**A Groth16 proof that SnarkJS accepts returns `False`.** Check the public inputs: SnarkJS's order (outputs first), one per `vkIC` entry after the first, and each already reduced below `r`. Then check that the key is the one that made the proof.

**A PLONK proof from SnarkJS returns `False`.** Expected for now: the transcripts differ ([#30](https://github.com/ADAOcommunity/zk/issues/30)).

**`aiken build` refuses a validator that takes a `BulletproofVerificationKey` as its redeemer, datum or parameter.** That's on purpose: the key must come from `setup` ([Verification keys](#verification-keys)).

**`aiken check` exits with 1 and prints no error.** Aiken prints compile errors only to a terminal. Run it in one rather than through a pipe or a captured shell.

**The compiler crashes with no message.** Aiken v1.1.21 was seen to crash on an anonymous function with a multi-statement body passed to `list.map`; move the body into a named function ([Bulletproofs report](./bulletproofs-implementation-report.md) §7).

**`aiken fmt` reformats the library's files.** Use Aiken v1.1.21. A feedback respondent reported that v1.1.24's formatter rejects the current code ([#42](https://github.com/ADAOcommunity/zk/issues/42)).
