# Aiken ZKP Standards Library

A standards-compliant Zero-Knowledge Proof (ZKP) library for Cardano smart contracts, implemented in Aiken. This library enables efficient on-chain verification while maintaining robust security guarantees.

## Project Overview

The Aiken ZKP Standards Library takes a pragmatic approach to implementing zero-knowledge proof systems on Cardano. We distinguish between committed features (current targets) and aspirational features (planned for future development).

This implementation is designed for Plutus v3, leveraging its built-in BLS12-381 curve functions to ensure efficient and secure verification of ZKPs. It emphasizes clarity and maintainability, making it suitable for educational/demonstrative purposes without sacrificing security.

## Status

All three verifiers are functional, covered by unit and property-based tests, and build cleanly (`aiken check` / `aiken build`, 136/136 tests passing). Both SNARK verifiers check the count and range of their public inputs, and the PLONK and Bulletproofs proof decoders reject any proof scalar outside `[0, r)`. Known issues are tracked as [open issues](https://github.com/ADAOcommunity/zk/issues), and the ones a test can show are pinned by `known_issue_*` tests. Each is **verification-only**: proof generation, circuit compilation, and (for Groth16/PLONK) trusted setup are assumed to happen off-chain, using external tooling this library does not provide. Full architecture, security arguments, and known limitations for each are written up in [`docs/`](./docs).

### Groth16

Status: Complete (verifier)

The Groth16 implementation ([`lib/groth`](./lib/groth)) is largely based on Modulo-P's [ak-381](https://github.com/Modulo-P/ak-381), with some ideas taken from [tarassh's implementation](https://github.com/tarassh/zkSNARK-under-the-hood/blob/main/groth16.py), and operates on native BLS12-381 pairing builtins throughout. It's tested against externally-generated proof/verification-key fixtures, both accepting valid proofs and rejecting a tampered one, and [`scripts/groth16_snarkjs_to_aiken.py`](./scripts/groth16_snarkjs_to_aiken.py) converts SnarkJS's key and proof files into this library's types. [Implementation report](./docs/groth16-implementation-report.md).

- [x] Generic Groth16 proof verifier system
- [x] Onchain verification tests
- [x] Worked example with circom and SnarkJS ([`docs/circom-example.md`](./docs/circom-example.md))
- [x] Example validator ([`validators/groth_claim.ak`](./validators/groth_claim.ak))

Wishlist:

- [ ] Integration into a merkelized validator

### Plonk

Status: Optimizing

The Plonk implementation ([`lib/plonk`](./lib/plonk)) is loosely based on perturbing's [plutus-plonk-example](https://github.com/perturbing/plutus-plonk-example), with several optimizations and restructuring to improve performance and clarity, a batched KZG opening, and a Keccak-256 Fiat–Shamir transcript hashed the way SnarkJS hashes it, so proofs from stock SnarkJS verify. It's tested against a proof made with SnarkJS 0.8.0, including rejection of tampered proofs and mismatched public inputs, and [`scripts/plonk_snarkjs_to_aiken.py`](./scripts/plonk_snarkjs_to_aiken.py) converts SnarkJS's key and proof files into this library's types. [`lib/plonk/compressed.ak`](./lib/plonk/compressed.ak) takes keys and proofs as compressed points, for provers that hash them that way. [Implementation report](./docs/plonk-implementation-report.md).

In a validator with a fixed key, a verification measures about 4.91M memory and 6.72B CPU at 2 public inputs, and each further input adds about 1.87M memory and 0.62B CPU, so it fits Cardano's per-transaction budget only up to 6 public inputs (§7 of the implementation report) — hence "Optimizing" rather than "Complete."

- [x] Generic Plonk proof verifier system
- [x] Onchain verification tests
- [x] Worked example with circom and SnarkJS ([`docs/circom-example.md`](./docs/circom-example.md#the-same-circuit-with-plonk))
- [x] Example validator ([`validators/plonk_claim.ak`](./validators/plonk_claim.ak))

Wishlist:

- [ ] Optimize further to fit within Plutus resource limits
- [ ] Integration into a merkelized validator

### Bulletproofs

Status: Complete (verifier and reference prover)

The Bulletproofs implementation ([`lib/bullet`](./lib/bullet)) is the only one of the three with no trusted setup, so this library implements and tests both a verifier *and* a reference prover directly, with no external fixtures required. [Implementation report](./docs/bulletproofs-implementation-report.md).

- [x] Generic Bulletproofs range-proof verifier and reference prover
- [x] Onchain verification tests, including boundary values and tamper rejection
- [x] Example validator ([`validators/range_gate.ak`](./validators/range_gate.ak))

Wishlist:

- [ ] Recursive inner-product-argument (IPA) compression, for `O(log n)` rather than `O(n)` proof size
- [ ] Integration into a merkelized validator

### Helper Functions

- Affine point operations - conversion to/from native types (`lib/common/blst_affine.ak`)
- Public-input check shared by Groth16 and PLONK: exact count, every input in `[0, r)` (`lib/common/inputs.ak`)
- BLS12-381 constants, the PLONK transcript hash, and scalar and G1 sums (`lib/common/common.ak`, tested in `lib/tests/common_tests.ak`).

## Aspirational ZKP Systems

- **Marlin**: Preprocessing zkSNARKs with Universal and Updatable SRS
- **Plonky2**: Advanced recursive proof composition

## Implementation

- Leverages PlutusV3's BLS12-381 curve builtin functions
- Focuses on efficient verification
- Maintains strong security guarantees
- See the per-protocol implementation reports in [`docs/`](./docs) for details

## Layout

```
lib/
  groth/    Groth16 verifier
  plonk/    PLONK verifier
  bullet/   Bulletproofs range-proof verifier and reference prover
  common/   Shared helpers: BLS12-381 constants, transcript hash and sums
            (common.ak), affine point checks and compression (blst_affine.ak),
            and the public-input and proof-scalar range checks (inputs.ak)
  tests/    Unit tests for all three verifiers (*_tests.ak), property-based
            tests (*_props.ak), and tests for the common helpers
            (common_tests.ak, inputs_tests.ak, point_tests.ak). The other
            unit tests are inside the modules, where they can use private
            functions: most of bullet's, in bullet.ak, and one of plonk's, in
            verifier.ak
validators/ An example validator for each proof system, which CI builds and tests
docs/
  step-by-step.md                       Protocol-level walkthrough of all three systems
  groth16-implementation-report.md      Architecture, design decisions, security argument
  plonk-implementation-report.md          "
  bulletproofs-implementation-report.md   "
  test-fixtures.md                      Where the test vectors came from
  usage.md                              Install, examples, reference and troubleshooting
  circom-example.md                     From a circom circuit to a proof verified in Aiken
fixtures/   The circuits, keys and proofs made for the tests, as SnarkJS writes them
scripts/    Converters from SnarkJS's files to Aiken, and CI's checks on them and on the compiled validators
```

To work on the library:

```sh
aiken check   # run the unit and property tests
aiken build   # compile and generate plutus.json
aiken fmt     # format .ak source
```

Each implementation report in `docs/` documents what's actually built, how it departs from a naive port of the underlying protocol, and its known limitations — read those before integrating one of these verifiers into a validator.

## Getting Started

### Prerequisites

- [Aiken](https://aiken-lang.org) v1.1.24, the version CI pins, targeting Plutus V3
- For Groth16 or PLONK, a prover and a trusted setup for your circuit, such as circom and SnarkJS: this library only verifies
- Familiarity with ZKP systems and Cardano validators

### Install

Add the package to your Aiken project, pinned to a commit (or a release tag once there is one):

```sh
aiken packages add adaocommunity/zk --version <commit>
```

It uses `aiken-lang/stdlib` v4.0.0, which `aiken new` puts in a new project. [`docs/usage.md`](./docs/usage.md#install) has the `aiken.toml` entry and details.

### Verify a proof

The smallest spending validator that checks a Groth16 proof against a key fixed in the script:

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

On its own that isn't enough: anyone can copy the proof from a pending transaction, and the spender picks the public inputs. [`validators/groth_claim.ak`](./validators/groth_claim.ak) is a fuller example that builds the inputs from the datum and ties the proof to the person who signs. The transaction has to list that person as a [required signer](./docs/usage.md#groth16). There's one for [PLONK](./validators/plonk_claim.ak) and one for [Bulletproofs](./validators/range_gate.ak) too. They show the pattern and aren't meant to hold real funds.

[`docs/usage.md`](./docs/usage.md) covers the PLONK and Bulletproofs verifiers, where keys come from and how to pin them, costs, every public function, and troubleshooting. [`docs/circom-example.md`](./docs/circom-example.md) goes from writing a circuit to verifying its proof in your own Aiken project, and [`docs/test-fixtures.md`](./docs/test-fixtures.md) shows how the test keys and proofs were made.

## Contributing

We welcome contributions! Please see our [Contributing Guide](./CONTRIBUTING.md) for:

- Development guidelines
- Submission process
- Testing requirements
