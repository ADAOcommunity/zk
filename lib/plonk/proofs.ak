use aiken/collection/list
use aiken/crypto/bitwise.{State}
use aiken/crypto/bls12_381/scalar.{Scalar, field_prime}
use common/blst_affine.{G1Affine, g1_affine_decode, g1_affine_uncompressed}
use common/inputs.{scalar_in_field}
use plonk/preinputs.{PreparedPlonkPreInputs}
use plonk/transcript.{challenges_to_zeta, points_bytes}

/// A PLONK proof, with one field for each field of SnarkJS's `proof.json`,
/// in the same order: `A`, `B`, `C`, `Z`, `T1` … `T3`, `Wxi`, `Wxiw`, then
/// `eval_a`, `eval_b`, `eval_c`, `eval_s1`, `eval_s2`, `eval_zw`. Points are
/// affine coordinates, as in `PlonkPreInputs`. It can be decoded from `Data`,
/// so a validator can take it as its redeemer.
pub type PlonkProof {
  commitment_a: G1Affine,
  commitment_b: G1Affine,
  commitment_c: G1Affine,
  commitment_z: G1Affine,
  t_low: G1Affine,
  t_mid: G1Affine,
  t_high: G1Affine,
  w_omega: G1Affine,
  w_omega_zeta: G1Affine,
  a_eval: Int,
  b_eval: Int,
  c_eval: Int,
  s_sig1_p: Int,
  s_sig2_p: Int,
  z_omega: Int,
}

/// A proof decoded by `plonk_prepare_proof`, or by
/// `plonk_prepare_compressed_proof` in `plonk/compressed`, for `verify_plonk`.
/// `verify_plonk` hashes the `transcript_*` bytes rather than the points, so
/// it relies on them being the points' own encodings, as those two functions
/// make them. Don't build one any other way. It can't be decoded from `Data`,
/// since its scalars are the stdlib's opaque `State`.
pub type PreparedPlonkProof {
  commitment_a: G1Element,
  commitment_b: G1Element,
  commitment_c: G1Element,
  commitment_z: G1Element,
  t_low: G1Element,
  t_mid: G1Element,
  t_high: G1Element,
  w_omega: G1Element,
  w_omega_zeta: G1Element,
  a_eval: State<Scalar>,
  b_eval: State<Scalar>,
  c_eval: State<Scalar>,
  s_sig1_p: State<Scalar>,
  s_sig2_p: State<Scalar>,
  z_omega: State<Scalar>,
  lagrange_inverses: List<State<Scalar>>,
  /// The points as the transcript hashes them, joined by round:
  /// `A B C`, `Z`, `T1 T2 T3`, and `Wxi Wxiw`.
  transcript_abc: ByteArray,
  transcript_z: ByteArray,
  transcript_t: ByteArray,
  transcript_w: ByteArray,
}

/// The inverse of `n · (ζ - ω^i)` for each domain generator, which
/// `verify_plonk` checks and uses for the Lagrange terms.
pub fn lagrange_inverses_at(
  preinputs: PreparedPlonkPreInputs,
  zeta: State<Scalar>,
) -> List<State<Scalar>> {
  list.map(
    preinputs.generators,
    fn(x) {
      let denom = scalar.mul(scalar.from_int(preinputs.n), scalar.sub(zeta, x))
      scalar.scale(denom, field_prime - 2)
    },
  )
}

/// Decode a proof and compute its Lagrange inverses for `verify_plonk`. Fails
/// unless every point has canonical coordinates on the curve and lies in the
/// prime-order subgroup (`g1_affine_decode`), and every evaluation lies in
/// `[0, r)`. The evaluations are hashed into the transcript only after they
/// are reduced mod `r`, so without the range check `x` and `x + r` would
/// verify alike, and one proof would have many encodings.
pub fn plonk_prepare_proof(
  preinputs: PreparedPlonkPreInputs,
  pub_inputs: List<Int>,
  proof: PlonkProof,
) -> PreparedPlonkProof {
  let transcript_abc =
    points_bytes([proof.commitment_a, proof.commitment_b, proof.commitment_c])
  let transcript_z = g1_affine_uncompressed(proof.commitment_z)
  let transcript_t = points_bytes([proof.t_low, proof.t_mid, proof.t_high])
  let (_, _, _, zeta) =
    challenges_to_zeta(
      preinputs.transcript_key,
      pub_inputs,
      transcript_abc,
      transcript_z,
      transcript_t,
    )

  PreparedPlonkProof {
    // decode the commitments, which also checks the coordinates the
    // transcript hashed
    commitment_a: g1_affine_decode(proof.commitment_a),
    commitment_b: g1_affine_decode(proof.commitment_b),
    commitment_c: g1_affine_decode(proof.commitment_c),
    commitment_z: g1_affine_decode(proof.commitment_z),
    t_low: g1_affine_decode(proof.t_low),
    t_mid: g1_affine_decode(proof.t_mid),
    t_high: g1_affine_decode(proof.t_high),
    w_omega: g1_affine_decode(proof.w_omega),
    w_omega_zeta: g1_affine_decode(proof.w_omega_zeta),
    // convert polynomial evaluations, failing unless each is in [0, r)
    a_eval: scalar_in_field(proof.a_eval),
    b_eval: scalar_in_field(proof.b_eval),
    c_eval: scalar_in_field(proof.c_eval),
    s_sig1_p: scalar_in_field(proof.s_sig1_p),
    s_sig2_p: scalar_in_field(proof.s_sig2_p),
    z_omega: scalar_in_field(proof.z_omega),
    lagrange_inverses: lagrange_inverses_at(preinputs, zeta),
    transcript_abc,
    transcript_z,
    transcript_t,
    transcript_w: points_bytes([proof.w_omega, proof.w_omega_zeta]),
  }
}
