//// Tests for `plonk/compressed`, the path for provers whose transcript hashes
//// compressed points. `verify_plonk` and its checks on inputs and inverses are
//// shared with the SnarkJS path and tested in `tests/plonk_props`; these cover
//// decoding, and which path accepts which proof.

use aiken/builtin.{keccak_256}
use aiken/collection/list
use aiken/crypto/bls12_381/g1
use aiken/crypto/bls12_381/scalar.{field_prime}
use aiken/fuzz
use aiken/primitive/bytearray
use common/blst_affine.{g1_affine_compress, g2_affine_compress}
use plonk/compressed.{
  CompressedPlonkPreInputs, CompressedPlonkProof,
  plonk_prepare_compressed_preinputs, plonk_prepare_compressed_proof,
}
use plonk/preinputs.{plonk_prepare_preinputs}
use plonk/proofs.{PreparedPlonkProof, plonk_prepare_proof}
use plonk/transcript.{challenge_u, hashed_bytes}
use plonk/verifier.{verify_plonk}
use tests/groth_props.{nonzero_scalar, update_at}
use tests/plonk_tests.{test_plonk_proof, test_plonk_pub_inputs, test_plonk_vkey}

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

// A proof whose prover hashed compressed points, made with an early version of
// perturbing's SnarkJS fork; see docs/test-fixtures.md.

pub const test_compressed_plonk_vkey: CompressedPlonkPreInputs =
  CompressedPlonkPreInputs {
    n_public: 2,
    power: 3,
    k1: 2,
    k2: 3,
    q_m: #"a2895f9dda8a8b871722a98a57cc32de4c1b476205de6e2b5393368c0c07394df510ab56cefb28b2ab2d00d6fcea967a",
    q_l: #"b2672205791566028e1e3ea54d10a981e8d161b7e390f5ed842e4ec824861f2054f1a4d45616e1635682387fec8c8e84",
    q_r: #"c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    q_o: #"82895f9dda8a8b871722a98a57cc32de4c1b476205de6e2b5393368c0c07394df510ab56cefb28b2ab2d00d6fcea967a",
    q_c: #"c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    s_sig1: #"b9a0ba24835aae11d7572802e3b85f18d9da84ef65536a70fce44a0c05420a4f1ab4cd35e45527655ad5b76b3c31976e",
    s_sig2: #"a3f4c8c8bf23ece96b83b3035ce9008ea285ed258b8103a2ecd8db75ca1f833ce64662a57d4224a074aa3634c2104681",
    s_sig3: #"a21bc0dd888347929d8deeb2e8847989cc59cdb626fda84e0f960d348c5a8c8de5f336d56dd13f48a73e3596a4fe720a",
    x2: #"ae0be8bf21c127ef7b0bbfcc0f36f35b8e3fdc5944886d7452ad1f76da5c2e5aaa2b43d77df8bdc5e84f50325a4fa286020c94e5a770f6135d2dbecf252478530c8cc8c3efc5238cdb89426b65c8ceb874d5d151b3c38d75500e9677a7a24b5e",
    w: 28761180743467419819834788392525162889723178799021384024940474588120723734663,
  }

pub const test_compressed_plonk_proof: CompressedPlonkProof =
  CompressedPlonkProof {
    commitment_a: #"b33316421f42765a239bcd97ba6abc154fbfd9dcf82f907335f07b1e11eeba832d0f608a5b3260a3eca6a58f9af83b36",
    commitment_b: #"ade6f882d37bffe8185cd79e53aec8495fd4ab66ed3d7c0dddd274cc5fd73def2ccd9e30ca203d332a42fa772b73b898",
    commitment_c: #"8d3035fc9df96c933c0d6bb0f7e86022df03f72a7b9d0f510b0daaa7e46fe7ecda85dd8e5854735b240dc52961791efa",
    commitment_z: #"af838c257f47048925be3c1c00a639be7f59110a961334586d7deb7135d96d87645fdf23fdad080a3806d792b1334271",
    t_low: #"8c4f156a2e8d2c618dacc3758406670b142cd185abed4fc02afec30a5d4c89fa0d18100a63618d047b2c0dd0dd320f19",
    t_mid: #"82930974dfb6af6bbb5f65e17868aff15f6508630d8a18fb8f5ef9b727810d7dafbc32edbb33ecc3645494c5b5443ad7",
    t_high: #"aa6d9379c45d7084c812c9d6b1da838e886ab94e2451cf20b04fd8953f9783143daf4b8a36c4f6e94c897751604e9d10",
    w_omega: #"b66b97b693f71744018bc54cb64910065695416fd9eb29d21fbbc0bf0ed2b70284b2e26226df9927c7e7369ccfb96e95",
    w_omega_zeta: #"a59c83365353c82d28225168caf2cecf0b8bf051526905de84cc789504688e280f519f56d2300616d6759b40ec4b1fed",
    a_eval: 22757212845473628986664301092572773725843860106781649491082133699785307937133,
    b_eval: 51429051849495352387445623433681097795689954214627149917980353176226473881347,
    c_eval: 48242326795347271969267233696976762494320046178030976356298515157950481259823,
    s_sig1_p: 49194979834930093396344655415079764564343526505778221100851639750638575027756,
    s_sig2_p: 12011587759165679750727880280659232729752930325587463363828179196808481389053,
    z_omega: 24019962433584515698965513494582469296076614442597410659646743422950745162859,
  }

pub const test_compressed_pub_inputs: List<Int> = [63, 7]

/// The SnarkJS fixture with its points compressed.
const snarkjs_vkey_compressed: CompressedPlonkPreInputs =
  CompressedPlonkPreInputs {
    n_public: test_plonk_vkey.n_public,
    power: test_plonk_vkey.power,
    k1: test_plonk_vkey.k1,
    k2: test_plonk_vkey.k2,
    q_m: g1_affine_compress(test_plonk_vkey.q_m),
    q_l: g1_affine_compress(test_plonk_vkey.q_l),
    q_r: g1_affine_compress(test_plonk_vkey.q_r),
    q_o: g1_affine_compress(test_plonk_vkey.q_o),
    q_c: g1_affine_compress(test_plonk_vkey.q_c),
    s_sig1: g1_affine_compress(test_plonk_vkey.s_sig1),
    s_sig2: g1_affine_compress(test_plonk_vkey.s_sig2),
    s_sig3: g1_affine_compress(test_plonk_vkey.s_sig3),
    x2: g2_affine_compress(test_plonk_vkey.x2),
    w: test_plonk_vkey.w,
  }

const snarkjs_proof_compressed: CompressedPlonkProof =
  CompressedPlonkProof {
    commitment_a: g1_affine_compress(test_plonk_proof.commitment_a),
    commitment_b: g1_affine_compress(test_plonk_proof.commitment_b),
    commitment_c: g1_affine_compress(test_plonk_proof.commitment_c),
    commitment_z: g1_affine_compress(test_plonk_proof.commitment_z),
    t_low: g1_affine_compress(test_plonk_proof.t_low),
    t_mid: g1_affine_compress(test_plonk_proof.t_mid),
    t_high: g1_affine_compress(test_plonk_proof.t_high),
    w_omega: g1_affine_compress(test_plonk_proof.w_omega),
    w_omega_zeta: g1_affine_compress(test_plonk_proof.w_omega_zeta),
    a_eval: test_plonk_proof.a_eval,
    b_eval: test_plonk_proof.b_eval,
    c_eval: test_plonk_proof.c_eval,
    s_sig1_p: test_plonk_proof.s_sig1_p,
    s_sig2_p: test_plonk_proof.s_sig2_p,
    z_omega: test_plonk_proof.z_omega,
  }

/// Prepare and verify, the way an on-chain caller would.
fn verifies(
  vkey: CompressedPlonkPreInputs,
  proof: CompressedPlonkProof,
  pub_inputs: List<Int>,
) -> Bool {
  let preinputs = plonk_prepare_compressed_preinputs(vkey)
  let prepared = plonk_prepare_compressed_proof(preinputs, pub_inputs, proof)
  verify_plonk(preinputs: preinputs, pub_inputs: pub_inputs, proof: prepared)
}

/// Decode `proof` against the fixture key and inputs, without verifying it.
fn prepare(proof: CompressedPlonkProof) -> PreparedPlonkProof {
  plonk_prepare_compressed_proof(
    plonk_prepare_compressed_preinputs(test_compressed_plonk_vkey),
    test_compressed_pub_inputs,
    proof,
  )
}

/// Apply `f` to one of the six evaluation scalars.
fn map_eval(
  proof: CompressedPlonkProof,
  which: Int,
  f: fn(Int) -> Int,
) -> CompressedPlonkProof {
  when which is {
    0 -> CompressedPlonkProof { ..proof, a_eval: f(proof.a_eval) }
    1 -> CompressedPlonkProof { ..proof, b_eval: f(proof.b_eval) }
    2 -> CompressedPlonkProof { ..proof, c_eval: f(proof.c_eval) }
    3 -> CompressedPlonkProof { ..proof, s_sig1_p: f(proof.s_sig1_p) }
    4 -> CompressedPlonkProof { ..proof, s_sig2_p: f(proof.s_sig2_p) }
    _ -> CompressedPlonkProof { ..proof, z_omega: f(proof.z_omega) }
  }
}

/// Replace one of the nine commitments.
fn with_commitment(
  proof: CompressedPlonkProof,
  which: Int,
  point: ByteArray,
) -> CompressedPlonkProof {
  when which is {
    0 -> CompressedPlonkProof { ..proof, commitment_a: point }
    1 -> CompressedPlonkProof { ..proof, commitment_b: point }
    2 -> CompressedPlonkProof { ..proof, commitment_c: point }
    3 -> CompressedPlonkProof { ..proof, commitment_z: point }
    4 -> CompressedPlonkProof { ..proof, t_low: point }
    5 -> CompressedPlonkProof { ..proof, t_mid: point }
    6 -> CompressedPlonkProof { ..proof, t_high: point }
    7 -> CompressedPlonkProof { ..proof, w_omega: point }
    _ -> CompressedPlonkProof { ..proof, w_omega_zeta: point }
  }
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

test compressed_plonk_verifies() {
  verifies(
    test_compressed_plonk_vkey,
    test_compressed_plonk_proof,
    test_compressed_pub_inputs,
  )
}

/// The points go into the transcript as given, in order. An honest proof
/// verifies whatever the last challenge, `u`, is, so only this test would
/// catch a missing `w_omega_zeta`.
test compressed_plonk_transcript_bytes() {
  let key =
    plonk_prepare_compressed_preinputs(test_compressed_plonk_vkey).transcript_key
  let proof = test_compressed_plonk_proof
  let prepared = prepare(proof)
  and {
    bytearray.length(key) == 384,
    bytearray.slice(key, 0, 47) == test_compressed_plonk_vkey.q_m,
    bytearray.slice(key, 336, 383) == test_compressed_plonk_vkey.s_sig3,
    challenge_u(prepared.w_omega, prepared.w_omega_zeta) == scalar.from_bytes(
      keccak_256(bytearray.concat(proof.w_omega, proof.w_omega_zeta)),
    ),
  }
}

/// Moving any public input to a different value in `[0, r)` must break the
/// proof.
test prop_compressed_plonk_rejects_changed_input(
  (index, delta) via fuzz.tuple(fuzz.int_between(0, 1), nonzero_scalar()),
) {
  let inputs =
    update_at(
      test_compressed_pub_inputs,
      index,
      fn(x) { ( x + delta ) % field_prime },
    )
  !verifies(test_compressed_plonk_vkey, test_compressed_plonk_proof, inputs)
}

/// Changing any evaluation scalar to another value in `[0, r)` must break the
/// proof.
test prop_compressed_plonk_rejects_tampered_evaluation(
  (which, delta) via fuzz.tuple(fuzz.int_between(0, 5), nonzero_scalar()),
) {
  !verifies(
    test_compressed_plonk_vkey,
    map_eval(
      test_compressed_plonk_proof,
      which,
      fn(x) { ( x + delta ) % field_prime },
    ),
    test_compressed_pub_inputs,
  )
}

/// Replacing any commitment with another valid point must break the proof.
test prop_compressed_plonk_rejects_replaced_commitment(
  (which, k) via fuzz.tuple(fuzz.int_between(0, 8), nonzero_scalar()),
) {
  let point = g1.compress(g1.scale(g1.generator, scalar.from_int(k)))
  !verifies(
    test_compressed_plonk_vkey,
    with_commitment(test_compressed_plonk_proof, which, point),
    test_compressed_pub_inputs,
  )
}

// ---------------------------------------------------------------------------
// Which path accepts which proof
// ---------------------------------------------------------------------------

/// Compressing a stock SnarkJS proof doesn't make it verify here: SnarkJS
/// hashed each point's `x` and `y`, so the challenges differ.
test compressed_snarkjs_proof_is_rejected() {
  !verifies(
    snarkjs_vkey_compressed,
    snarkjs_proof_compressed,
    test_plonk_pub_inputs,
  )
}

/// A key prepared by one module with a proof prepared by the other is
/// rejected, both ways round, even for the same key and proof.
test mixed_key_and_proof_paths_are_rejected() {
  let affine_key = plonk_prepare_preinputs(test_plonk_vkey)
  let compressed_key =
    plonk_prepare_compressed_preinputs(snarkjs_vkey_compressed)
  and {
    !verify_plonk(
      preinputs: affine_key,
      pub_inputs: test_plonk_pub_inputs,
      proof: plonk_prepare_compressed_proof(
        affine_key,
        test_plonk_pub_inputs,
        snarkjs_proof_compressed,
      ),
    ),
    !verify_plonk(
      preinputs: compressed_key,
      pub_inputs: test_plonk_pub_inputs,
      proof: plonk_prepare_proof(
        compressed_key,
        test_plonk_pub_inputs,
        test_plonk_proof,
      ),
    ),
  }
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// The transcript hashes a point's bytes as given, so each point must have one
/// encoding. `t_mid`'s `x` is small enough that `x + p` still fits beside the
/// flag bits, and that second encoding must not decode.
test compressed_plonk_rejects_x_above_p() fail {
  let shifted =
    bytearray.from_int_big_endian(
      bytearray.to_int_big_endian(test_compressed_plonk_proof.t_mid) + p,
      48,
    )
  hashed_bytes(
    prepare(
      CompressedPlonkProof { ..test_compressed_plonk_proof, t_mid: shifted },
    ).t_mid,
  ) != #""
}

const p: Int =
  0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab

/// An uncompressed point, `x` then `y`, doesn't decode.
test compressed_plonk_rejects_wrong_length() fail {
  let long =
    bytearray.concat(
      test_compressed_plonk_proof.t_mid,
      test_compressed_plonk_proof.t_mid,
    )
  hashed_bytes(
    prepare(CompressedPlonkProof { ..test_compressed_plonk_proof, t_mid: long }).t_mid,
  ) != #""
}

/// An evaluation shifted by `k * r` doesn't decode, for any of the six, so one
/// proof can't be given in many forms (ADAOcommunity/zk#28).
test prop_compressed_plonk_rejects_evaluation_out_of_field(
  (which, k, below) via fuzz.tuple3(
    fuzz.int_between(0, 5),
    fuzz.int_between(1, 1000),
    fuzz.bool(),
  ),
) fail {
  let shift =
    if below {
      -k * field_prime
    } else {
      k * field_prime
    }
  list.length(
    prepare(map_eval(test_compressed_plonk_proof, which, fn(x) { x + shift })).lagrange_inverses,
  ) > 0
}
