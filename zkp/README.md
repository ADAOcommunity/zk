# zkp

Aiken package containing this project's three zero-knowledge proof verifiers, targeting Plutus V3 on Cardano. See the repository root [README](../README.md) and [specification.md](../specification.md) for project-level scope and status.

## Layout

```
lib/
  groth/    Groth16 verifier
  plonk/    PLONK verifier
  bullet/   Bulletproofs range-proof verifier and reference prover
  common/   Shared helpers: BLS12-381 constants, transcript hash and sums
            (common.ak), affine point checks and compression (blst_affine.ak),
            and the public-input and proof-scalar range checks (inputs.ak)
  tests/    Unit tests for groth and plonk (bullet's unit tests live alongside
            bullet.ak), property-based tests for all three (*_props.ak),
            and tests for the common helpers (common_tests.ak)
docs/
  step-by-step.md                       Protocol-level walkthrough of all three systems
  groth16-implementation-report.md      Architecture, design decisions, security argument
  plonk-implementation-report.md          "
  bulletproofs-implementation-report.md   "
  test-fixtures.md                      Where the Groth16 and PLONK test vectors came from
  usage.md                              Install, examples, reference and troubleshooting
```

## Working with this package

```sh
aiken check   # run the unit and property tests
aiken build   # compile and generate plutus.json
aiken fmt     # format .ak source
```

Each implementation report in `docs/` documents what's actually built, how it departs from a naive port of the underlying protocol, and its known limitations — read those before integrating one of these verifiers into a validator.
