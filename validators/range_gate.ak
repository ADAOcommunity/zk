//// Example: a spending validator that checks a Bulletproofs range proof.
////
//// The datum holds an owner and a Pedersen commitment to a hidden number. To
//// spend the output, the owner signs and proves that the number is in
//// [0, 256), without showing it.
////
//// The proof says nothing about where the commitment came from. Whoever locks
//// the output writes it, so an application has to have its own reason to trust
//// it, such as an issuer's signature or an earlier transaction.
////
//// It also keeps an `aiken build` crash from coming back: v1.1.24 can't compile
//// a validator that hashes constants to a curve point inside a function, as
//// `setup` once did, and `aiken check` doesn't notice (docs/usage.md).

use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use aiken/crypto/bls12_381/g1
use bullet/bullet.{CompressedBulletproofProof, setup, uncompress_proof, verify}
use cardano/address
use cardano/assets
use cardano/script_context.{ScriptContext, Spending}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use tests/bullet_tests.{fixed_commitment, fixed_proof}

/// What the output is locked with. `commitment` is a compressed G1 point.
pub type Sealed {
  owner: VerificationKeyHash,
  commitment: ByteArray,
}

validator range_gate {
  spend(
    datum: Option<Sealed>,
    proof: CompressedBulletproofProof,
    _own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(Sealed { owner, commitment }) = datum

    and {
      // The proof isn't tied to a transaction, so anyone could copy it. The
      // signature is what stops them from spending the output with it.
      // `extra_signatories` holds the required signers that the transaction
      // lists, and the ledger checks that each of them signed it.
      list.has(self.extra_signatories, owner),
      // `setup`'s 8 is the range, 2^8. Fix it here: read from the transaction,
      // it would let the spender choose the range.
      verify(setup(8), g1.decompress(commitment), uncompress_proof(proof)),
    }
  }

  else(_) {
    fail
  }
}

// --- Tests ---------------------------------------------------------------
//
// Each one runs the validator on a whole transaction that spends an output
// locked with a commitment to 200. docs/test-fixtures.md says how the commitment
// and its proof were made.

const owner = #"0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5"

const thief = #"ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544"

const own_ref =
  OutputReference {
    transaction_id: #"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
    output_index: 0,
  }

/// Spends the locked output, pays `to`, and is signed by `to`.
fn unlock_tx(datum: Sealed, to: ByteArray) {
  let script = address.from_script(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let locked = Output {
    address: script,
    value: assets.from_lovelace(5_000_000),
    datum: InlineDatum(datum),
    reference_script: None,
  }
  let paid = Output {
    address: address.from_verification_key(to),
    value: assets.from_lovelace(4_000_000),
    datum: NoDatum,
    reference_script: None,
  }
  Transaction {
    ..transaction.placeholder,
    inputs: [Input { output_reference: own_ref, output: locked }],
    outputs: [paid],
    fee: 1_000_000,
    extra_signatories: [to],
  }
}

test owner_can_unlock() {
  let datum = Sealed { owner, commitment: fixed_commitment }
  range_gate.spend(Some(datum), fixed_proof, own_ref, unlock_tx(datum, owner))
}

test copied_proof_needs_the_owners_signature() {
  let datum = Sealed { owner, commitment: fixed_commitment }
  !range_gate.spend(Some(datum), fixed_proof, own_ref, unlock_tx(datum, thief))
}

/// A commitment to another number (here the original plus g, so 201) isn't what
/// the proof is about.
test proof_for_another_commitment_fails() {
  let commitment = g1.compress(
    g1.add(g1.decompress(fixed_commitment), g1.generator),
  )
  let datum = Sealed { owner, commitment }
  !range_gate.spend(Some(datum), fixed_proof, own_ref, unlock_tx(datum, owner))
}

test tampered_proof_fails() {
  let datum = Sealed { owner, commitment: fixed_commitment }
  let proof = CompressedBulletproofProof {
    ..fixed_proof,
    mu: fixed_proof.mu + 1,
  }
  !range_gate.spend(Some(datum), proof, own_ref, unlock_tx(datum, owner))
}

/// An output without a datum has no commitment to check.
test missing_datum_fails() fail {
  let datum = Sealed { owner, commitment: fixed_commitment }
  range_gate.spend(None, fixed_proof, own_ref, unlock_tx(datum, owner))
}

// --- Contexts for the compiled script ------------------------------------
//
// scripts/check_validators.py runs the script in plutus.json on each of these.
// The name says whether it has to accept or reject.

/// What the ledger passes the script to spend the locked output.
fn context(redeemer: CompressedBulletproofProof, self: Transaction) -> Data {
  let datum: Data = Sealed { owner, commitment: fixed_commitment }
  let context: Data = ScriptContext {
    transaction: self,
    redeemer,
    info: Spending { output: own_ref, datum: Some(datum) },
  }
  context
}

pub fn accepts_the_owner() -> Data {
  let datum = Sealed { owner, commitment: fixed_commitment }
  context(fixed_proof, unlock_tx(datum, owner))
}

pub fn rejects_a_copied_proof() -> Data {
  let datum = Sealed { owner, commitment: fixed_commitment }
  context(fixed_proof, unlock_tx(datum, thief))
}

pub fn rejects_a_tampered_proof() -> Data {
  let datum = Sealed { owner, commitment: fixed_commitment }
  let proof = CompressedBulletproofProof {
    ..fixed_proof,
    mu: fixed_proof.mu + 1,
  }
  context(proof, unlock_tx(datum, owner))
}
