//// The PLONK Fiat-Shamir transcript, hashed the way SnarkJS hashes it.
////
//// SnarkJS's PLONK verifier (`calculateChallenges` in `plonk_verify.js`)
//// uses its `Keccak256Transcript`, which writes each G1 point as 96 bytes,
//// `x` then `y` (`g1_affine_uncompressed`), and each scalar as 32 big-endian
//// bytes, and reads each Keccak-256 digest as a big-endian integer mod r.
//// These functions hash the same bytes in the same order, so a proof from
//// stock SnarkJS gets the same challenges here as in SnarkJS.
////
//// The challenge functions take the points as bytes. `plonk/compressed` gives
//// them each point's 48-byte compressed encoding instead, for provers that
//// hash that.

use aiken/builtin.{keccak_256}
use aiken/collection/list
use aiken/crypto/bitwise.{State}
use aiken/crypto/bls12_381/scalar.{Scalar}
use aiken/primitive/bytearray
use common/blst_affine.{G1Affine, g1_affine_uncompressed}
use common/common.{concat_and_keccak_256}

/// The points as the transcript hashes them, joined in order.
pub fn points_bytes(points: List<G1Affine>) -> ByteArray {
  list.foldr(
    points,
    #"",
    fn(point, acc) { bytearray.concat(g1_affine_uncompressed(point), acc) },
  )
}

/// The challenges β, γ, α and ζ, in that order. β hashes the key's eight
/// points, the public inputs, then `A`, `B` and `C`; γ hashes β; α hashes β, γ
/// and `Z`; ζ hashes α and `T1`, `T2`, `T3`. The point arguments are
/// those points joined: `points_bytes`, or their compressed encodings for
/// `plonk/compressed`.
pub fn challenges_to_zeta(
  key_points: ByteArray,
  pub_inputs: List<Int>,
  abc: ByteArray,
  z: ByteArray,
  t: ByteArray,
) -> (State<Scalar>, State<Scalar>, State<Scalar>, State<Scalar>) {
  let pub_input_bytes =
    list.map(pub_inputs, fn(x) { scalar.to_bytes(scalar.from_int(x)) })
  let beta =
    scalar.from_bytes(
      concat_and_keccak_256([key_points, ..list.concat(pub_input_bytes, [abc])]),
    )
  let gamma = scalar.from_bytes(keccak_256(scalar.to_bytes(beta)))
  let alpha =
    scalar.from_bytes(
      concat_and_keccak_256([scalar.to_bytes(beta), scalar.to_bytes(gamma), z]),
    )
  let zeta =
    scalar.from_bytes(concat_and_keccak_256([scalar.to_bytes(alpha), t]))
  (beta, gamma, alpha, zeta)
}

/// The challenge v, which hashes ζ and the six evaluations in the proof's
/// order: `a`, `b`, `c`, `s1`, `s2`, `zw`.
pub fn challenge_v(
  zeta: State<Scalar>,
  evals: List<State<Scalar>>,
) -> State<Scalar> {
  scalar.from_bytes(
    concat_and_keccak_256(list.map([zeta, ..evals], scalar.to_bytes)),
  )
}

/// The challenge u, which hashes `Wxi` and `Wxiw` (`w_omega` and
/// `w_omega_zeta`), given joined like the points in `challenges_to_zeta`.
pub fn challenge_u(w: ByteArray) -> State<Scalar> {
  scalar.from_bytes(keccak_256(w))
}
