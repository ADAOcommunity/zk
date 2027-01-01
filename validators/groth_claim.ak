//// Example: a spending validator that checks a Groth16 proof.
////
//// Someone locks funds with a number in the datum. To take them, you prove
//// that you know two factors of that number, without showing the factors, and
//// name a recipient, who has to sign. The proof is made for that recipient, so
//// somebody who copies it from a pending transaction can't use it.
////
//// It's a pattern to copy, not something to lock real funds with. The circuit
//// (fixtures/claim/claim.circom) is a toy that anyone can prove, and one person
//// made its keys, which are fit for tests only.

use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use aiken/primitive/bytearray
use cardano/address
use cardano/assets
use cardano/script_context.{ScriptContext, Spending}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use groth/groth.{CompressedProof, CompressedVK, verify_compressed}

/// What the output's owner locks it with.
pub type Claim {
  product: Int,
}

pub type ClaimRedeemer {
  recipient: VerificationKeyHash,
  proof: CompressedProof,
}

// The circuit's verification key. As a constant it is part of the script, so
// the script's hash pins it. Never read a key from the datum or redeemer as it
// is: whoever chooses the key can prove anything.
pub const vk: CompressedVK =
  CompressedVK {
    alpha: #"b83660cd4ca902ddf4ca39a0e92be6b03193b8acfaefef534d78c588edeb96dda5d5c2384e4dc6ff5a99dbb964e5d32f",
    beta: #"8cd1d5b1716b26471070e8ff5cb505ce4fbe6b40d3218314bc62baad8a856fa379dad54f1e6395bc273725ca55a33fb6164faa94a4c44c3dc7113093331259d0867ab077aa368a4505773feedb877a939a88cda2290933319559ed60572becab",
    gamma: #"93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
    delta: #"889f072b2c906eb8576913b58e11e61ca37f5255d3c306492da01beb31e27b1173e14390212645b0f22efb2d993fe59a01956d30479cdccb129d4464c4f9a190ed9441c0f6cfee56e95bffc0299d328c55eb0c5f75443b312ecc6c58b04e79b3",
    vkIC: [
      #"b7dab4f9ce825c35a6a79d5436694a80f4bc8f67cd2eedccac95404696799196a5ec15b5174432fec23b03613c58c258",
      #"a057d9a3115efc6c6c40d12c53658fc7d7350c50fa5d809866353d68204716bfa19f9a551a32940a0e2b2c136333b072",
      #"a6924b7fdad0994ff24f454f0d8875c93067c047c6619799fc0bc66e841421b682b9a0b67456851df1db7558d14f0381",
    ],
  }

validator groth_claim {
  spend(
    datum: Option<Claim>,
    redeemer: ClaimRedeemer,
    _own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(Claim { product }) = datum
    let ClaimRedeemer { recipient, proof } = redeemer

    // The public inputs, in the circuit's order: its output, then `recipient`.
    // The validator builds them itself. Reading them from the redeemer would
    // let the spender choose which statement to prove.
    let public_inputs = [product, bytearray.to_int_big_endian(recipient)]

    and {
      // `extra_signatories` holds the required signers that the transaction
      // lists, and the ledger checks that each of them signed it.
      list.has(self.extra_signatories, recipient),
      verify_compressed(vk, proof, public_inputs),
    }
  }

  else(_) {
    fail
  }
}

// --- Tests ---------------------------------------------------------------
//
// Each one runs the validator on a whole transaction that spends an output
// locked with `Claim { product: 63 }`. The key, the proof and the circuit are in
// fixtures/claim/, and scripts/check_fixtures.py checks these constants match.

const recipient = #"0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5"

const thief = #"ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544"

pub const claim_proof: CompressedProof =
  CompressedProof {
    a: #"a3468f1cd3fa55eebc75ed5a954aeb0d185730fd0b4d358de8aeaf3549e7b89c3b9cf11a9ab96cb1c0edb83bf2e969c7",
    b: #"ae516dfeac93d9faef9ca9ae8fa9ea64faaccaac4dfb952bdf867814189569dd5c877e93fff0dbcd08a3e7d438f377ec0976405ac22a7d34c69a16164c7bd9900bd3bcd4c0993a211f5e3a6dd807dd959ecb99368bddfe7e3bae39bc3633c470",
    c: #"8d5c3673931cbf49974b1b5ec139f8be1fe29404979a3e2c6e30a11be144d0b132c351550e55e58cafd281cecdf0bc46",
  }

// The public values SnarkJS wrote for the proof, in its public.json.
pub const claim_inputs: List<Int> =
  [63, 1064301162546332972957282690145644145414265466434273735855322670261]

const own_ref =
  OutputReference {
    transaction_id: #"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
    output_index: 0,
  }

/// Spends the locked output, pays `to`, and is signed by `signers`.
fn claim_tx(product: Int, to: ByteArray, signers: List<ByteArray>) {
  let script = address.from_script(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let locked = Output {
    address: script,
    value: assets.from_lovelace(5_000_000),
    datum: InlineDatum(Claim { product }),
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
    extra_signatories: signers,
  }
}

/// The public inputs of the transaction below are the ones the proof was made for.
test public_inputs_match_snarkjs() {
  claim_inputs == [63, bytearray.to_int_big_endian(recipient)]
}

test recipient_can_claim() {
  groth_claim.spend(
    Some(Claim { product: 63 }),
    ClaimRedeemer { recipient, proof: claim_proof },
    own_ref,
    claim_tx(63, recipient, [recipient]),
  )
}

/// Anyone can read a proof out of a pending transaction. Submitting it without
/// the recipient's signature gets them nothing.
test copied_proof_needs_the_recipients_signature() {
  !groth_claim.spend(
    Some(Claim { product: 63 }),
    ClaimRedeemer { recipient, proof: claim_proof },
    own_ref,
    claim_tx(63, thief, [thief]),
  )
}

/// Nor does putting their own key hash next to the copied proof.
test copied_proof_fails_for_another_recipient() {
  !groth_claim.spend(
    Some(Claim { product: 63 }),
    ClaimRedeemer { recipient: thief, proof: claim_proof },
    own_ref,
    claim_tx(63, thief, [thief]),
  )
}

/// The product comes from the datum, so a proof about one output's number can't
/// spend an output that holds another.
test proof_for_another_product_fails() {
  !groth_claim.spend(
    Some(Claim { product: 65 }),
    ClaimRedeemer { recipient, proof: claim_proof },
    own_ref,
    claim_tx(65, recipient, [recipient]),
  )
}

test tampered_proof_fails() {
  let proof = CompressedProof {
    ..claim_proof,
    a: claim_proof.c,
    c: claim_proof.a,
  }
  !groth_claim.spend(
    Some(Claim { product: 63 }),
    ClaimRedeemer { recipient, proof },
    own_ref,
    claim_tx(63, recipient, [recipient]),
  )
}

/// An output without a datum has no number to prove anything about.
test missing_datum_fails() fail {
  groth_claim.spend(
    None,
    ClaimRedeemer { recipient, proof: claim_proof },
    own_ref,
    claim_tx(63, recipient, [recipient]),
  )
}

// --- Contexts for the compiled script ------------------------------------
//
// scripts/check_validators.py runs the script in plutus.json on each of these.
// The name says whether it has to accept or reject.

/// What the ledger passes the script to spend the locked output.
fn context(redeemer: ClaimRedeemer, self: Transaction) -> Data {
  let datum: Data = Claim { product: 63 }
  let context: Data = ScriptContext {
    transaction: self,
    redeemer,
    info: Spending { output: own_ref, datum: Some(datum) },
  }
  context
}

pub fn accepts_the_recipient() -> Data {
  context(
    ClaimRedeemer { recipient, proof: claim_proof },
    claim_tx(63, recipient, [recipient]),
  )
}

pub fn rejects_a_missing_signature() -> Data {
  context(
    ClaimRedeemer { recipient, proof: claim_proof },
    claim_tx(63, recipient, []),
  )
}

pub fn rejects_a_copied_proof() -> Data {
  context(
    ClaimRedeemer { recipient: thief, proof: claim_proof },
    claim_tx(63, thief, [thief]),
  )
}

pub fn rejects_a_tampered_proof() -> Data {
  let proof = CompressedProof {
    ..claim_proof,
    a: claim_proof.c,
    c: claim_proof.a,
  }
  context(
    ClaimRedeemer { recipient, proof },
    claim_tx(63, recipient, [recipient]),
  )
}
