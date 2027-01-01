//// Example: a spending validator that checks a PLONK proof.
////
//// Someone locks funds with a number in the datum. To take them, you prove
//// that you know two factors of that number, without showing the factors, and
//// name a recipient, who has to sign. The proof is made for that recipient, so
//// somebody who copies it from a pending transaction can't use it.
////
//// It's a pattern to copy, not something to lock real funds with. The circuit
//// (fixtures/claim/claim.circom) is a toy that anyone can prove, and one person
//// made its keys, which are fit for tests only.
////
//// validators/groth_claim.ak is the same contract with a Groth16 proof, which is
//// much cheaper to check.

use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use aiken/primitive/bytearray
use cardano/address
use cardano/assets
use cardano/script_context.{ScriptContext, Spending}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
}
use common/blst_affine.{G1Infinity, G1Point, G2Point}
use plonk/preinputs.{PlonkPreInputs, plonk_prepare_preinputs}
use plonk/proofs.{PlonkProof, plonk_prepare_proof}
use plonk/verifier.{verify_plonk}

/// What the output's owner locks it with.
pub type Claim {
  product: Int,
}

pub type ClaimRedeemer {
  recipient: VerificationKeyHash,
  proof: PlonkProof,
}

// The circuit's verification key. As a constant it is part of the script, so
// the script's hash pins it. Never read a key from the datum or redeemer as it
// is: whoever chooses the key can prove anything.
pub const vk: PlonkPreInputs =
  PlonkPreInputs {
    n_public: 2,
    power: 3,
    k1: 2,
    k2: 3,
    q_m: G1Point {
      x: #"0ded2862a592dbfddebfde60905ad46362f3ee9956a75c327d7154144f9e4829d7cb207fee4c330f7c5b82e0be0429ff",
      y: #"124b26460e66064df8d50e19248146464e24fe65e4c491f88d81b9ca362e79bf38c847ae6b5240fc815e6d1a49600956",
    },
    q_l: G1Point {
      x: #"0b674af1568dca2bdfe1ba5219c0d5d0c8dbd8b254d41dde27d39b49f45fa48109338484cc42b602913a648c01e0d6f9",
      y: #"143bedaae76d741244c448c7de44a83ea05f07c590c0d7d7cf887d7464ba91beea5e17bd5bbcf05c6ab57a8bd3a70f24",
    },
    q_r: G1Infinity,
    q_o: G1Point {
      x: #"0ded2862a592dbfddebfde60905ad46362f3ee9956a75c327d7154144f9e4829d7cb207fee4c330f7c5b82e0be0429ff",
      y: #"07b5eba42b19e04c5246999d1eca669116524d1f0ec080c6d9af18d6c0827c64e5e3b8504601bf0338a092e5b69fa155",
    },
    q_c: G1Infinity,
    s_sig1: G1Point {
      x: #"07acc52a87bf13df21c1457a5a8b8c250b2a64ce2655db408db6c971b22c91434b7d3db8829304351acae20b310557b6",
      y: #"17656d53c1e14953862cbce880a5441eeee3ed264f96b80b7df7a322ad8d3d94aa4e271904d05f5eaa80e588802e58a0",
    },
    s_sig2: G1Point {
      x: #"116b4b34bbe68150912a8cc8509d283ba2e815759663064c13951b52835185770adb5d4f5ef219136a5c957e1983f9f5",
      y: #"0dc47ede0adf03152eed94db705566a530a8188e1a9e5988e386e4ca4221ca2c10d86c37a3e4acc68723d608d1f5e037",
    },
    s_sig3: G1Point {
      x: #"070c29d6da47271b96f280def0a7413d1d71e547c3f52688e2aa40c793554095f64b52be6718480f76c97eb0f9e7cc69",
      y: #"11f7da7514b7c25205e42b1f3a636478d56b2d390a356b08122dfb1bb8c317d49820fcd0faf74a13546931ed0a484379",
    },
    x2: G2Point {
      x: (
        #"0f16e981db26fd18a74f04e181f1047d4a425b9e567a5271e3dde93d3ca2fa842a3277af2e33f82a529f41622644f42a",
        #"1685db7d251248ffb4471f0575e169f24ee30b9fc1cc083f7c239c48251078d3497054998667277701974138d6635e97",
      ),
      y: (
        #"0976e7fb84a3d8aecb527126be9eea4664cef637e56b1a6edb9542e2e326d193e49ce1596e06a747aca27cc8f033eec5",
        #"164981b0d46e00ea933fd2574aa17607a7cdc57afaa01d7b1caa5147674fd63eab52b19ff044e60fe22e520b0d074969",
      ),
    },
    w: 28761180743467419819834788392525162889723178799021384024940474588120723734663,
  }

validator plonk_claim {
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
    let key = plonk_prepare_preinputs(vk)
    let public_inputs = [product, bytearray.to_int_big_endian(recipient)]

    and {
      // `extra_signatories` holds the required signers that the transaction
      // lists, and the ledger checks that each of them signed it.
      list.has(self.extra_signatories, recipient),
      verify_plonk(
        key,
        public_inputs,
        plonk_prepare_proof(key, public_inputs, proof),
      ),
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

pub const claim_proof: PlonkProof =
  PlonkProof {
    commitment_a: G1Point {
      x: #"09e6c9f57c8bd9afc837fa0feec9d570ba9044a4d08511d150170d84dcfd92b9722bce9e32c8447ff08afbb8ee0adcca",
      y: #"0793e97d4f15bd7425233e6a37cddbf6f1dbd52862ecad3d616022c2f2d50bb28f0c0c0b5cee5e24b41395a8ae1bd901",
    },
    commitment_b: G1Point {
      x: #"02122bfe91afa19c27b2403aea3f00b2a711e01d743f6402dbf1b86944ed72502ec839c6838b77472348b5c166f010e0",
      y: #"08bdbf0f3445a4eeedf39d408b19c49b7e77834361f1bcfee022fb8f88015bb8d476f47ca11455cb55efaa583af06b08",
    },
    commitment_c: G1Point {
      x: #"172ecd275aad63e06f953f624305c048ac64afd13c43c97305227eba765a31210dd2e2f500abbe1a9e3c1f129bf68eb4",
      y: #"0d648a2779dd7f518164cd58a3610e638a47ae41c9dac735bf79c641afb009c8acd72fc3a1ce4894d3e850e5aeb18601",
    },
    commitment_z: G1Point {
      x: #"13d8d457ed18993cf4a9d0f4e7f95546fd634bd06c289136593705ee324a1882a2c6238b9c2c8800f7e481ceebf17d3a",
      y: #"101f23b4bdae763e33caae1a9999f6ea17add3cf60a38c6c9cdaf63a7318aadcbce4d4cf707fdab7d73bce9d0d34721a",
    },
    t_low: G1Point {
      x: #"0a741612537412212152e6649131ef5c806b5c405a6fbad1b18c59e6cb6320213e72a39c12c31182ea809d8917f91df4",
      y: #"10f5f7cd17cd601cd9af30cfdb18ab952c7e51e203347b9f5e0a38656e1ab8ee2e40bd64575a407f9d5a9f4db02271cd",
    },
    t_mid: G1Point {
      x: #"0daf5a981fe71ef4c38f3d4aae685153d0286037bfc77942f5136d7df88a194654afdf6f7be288976baff732f3111919",
      y: #"19359daf68d37bd9f04a8779095bb2dcc37bae2f794e9b6ec8f73172b38237954fd06bfaf0c823c1d0cc95f64f2a4221",
    },
    t_high: G1Point {
      x: #"074cc0219c1ad1ee0ae26ec4e832a90301d78292367cc1727c012530975ad118ffeeaff127a3cc35589dd55bfa0065ef",
      y: #"063933a180bca3698dbf7e05f2eaa79c88a54365c738eb21e20ec34a614853dbcd1dd1e23d4f0589037bd58b90d3d29b",
    },
    w_omega: G1Point {
      x: #"17d63c3d27b1286a4ed4891b5eff9abeca1dc40296402e47f4f451b265eddab2505cc1aa0fcea10f8bd50eb5a3cbf84c",
      y: #"1635a697767c4b171a792b89d80642ffd19932106ac5f64be796a7626810371892646539d42aa00b42248eb213b35178",
    },
    w_omega_zeta: G1Point {
      x: #"156ac5571677aea5ab52d8a59099861cfb387306ba5442900547046a934c908953d9b2935a0bf2dab8adcb07bc426f28",
      y: #"08c06c77b1aa1e6368b3717fce9a128200392d69f377cd097d50453250cfa056a34f12be61191f93f2b307d3d4a61735",
    },
    a_eval: 49734182702031376528520266600707498225604035154518183762010222913067747081374,
    b_eval: 45994398930687196559304110085277273101515759921826777336590722592140481488586,
    c_eval: 36586093054024352249712401304726656109510227986579009445300458458376839393396,
    s_sig1_p: 51087510231411662177568257595666078038885076899651545400351555422834824097736,
    s_sig2_p: 48911044075691302822928520739432936646387354496043834483253745184984118032777,
    z_omega: 18236273590071615932511056447095908482489365419490489185771658281270123813999,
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
  plonk_claim.spend(
    Some(Claim { product: 63 }),
    ClaimRedeemer { recipient, proof: claim_proof },
    own_ref,
    claim_tx(63, recipient, [recipient]),
  )
}

/// Anyone can read a proof out of a pending transaction. Submitting it without
/// the recipient's signature gets them nothing.
test copied_proof_needs_the_recipients_signature() {
  !plonk_claim.spend(
    Some(Claim { product: 63 }),
    ClaimRedeemer { recipient, proof: claim_proof },
    own_ref,
    claim_tx(63, thief, [thief]),
  )
}

/// Nor does putting their own key hash next to the copied proof.
test copied_proof_fails_for_another_recipient() {
  !plonk_claim.spend(
    Some(Claim { product: 63 }),
    ClaimRedeemer { recipient: thief, proof: claim_proof },
    own_ref,
    claim_tx(63, thief, [thief]),
  )
}

/// The product comes from the datum, so a proof about one output's number can't
/// spend an output that holds another.
test proof_for_another_product_fails() {
  !plonk_claim.spend(
    Some(Claim { product: 65 }),
    ClaimRedeemer { recipient, proof: claim_proof },
    own_ref,
    claim_tx(65, recipient, [recipient]),
  )
}

test tampered_proof_fails() {
  let proof = PlonkProof { ..claim_proof, a_eval: claim_proof.a_eval + 1 }
  !plonk_claim.spend(
    Some(Claim { product: 63 }),
    ClaimRedeemer { recipient, proof },
    own_ref,
    claim_tx(63, recipient, [recipient]),
  )
}

/// An output without a datum has no number to prove anything about.
test missing_datum_fails() fail {
  plonk_claim.spend(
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
  let proof = PlonkProof { ..claim_proof, a_eval: claim_proof.a_eval + 1 }
  context(
    ClaimRedeemer { recipient, proof },
    claim_tx(63, recipient, [recipient]),
  )
}
