//// Unit tests for the Bulletproofs range-proof verifier that don't make their
//// own proofs. The tests in `bullet/bullet` and `tests/bullet_props` prove and
//// verify with the same code, so they can't notice a change that affects both
//// sides alike, such as another generator or a value left out of the transcript.

use aiken/crypto/bls12_381/g1
use aiken/crypto/bls12_381/scalar
use bullet/bullet.{
  CompressedBulletproofProof, commit_value, setup, uncompress_proof, verify,
}

/// A commitment to 200 with blinding 12345, and a proof at n = 8 that 200 is in
/// [0, 256). Made with this library on Aiken v1.1.21; `docs/test-fixtures.md`
/// says how to make them again. If a test here fails, commitments and proofs
/// made with earlier versions may no longer verify, so don't replace these
/// unless that is intended.
pub const fixed_commitment: ByteArray =
  #"934082b833449358d0e24a72602a0e6814c6805a18e770f7bedaa73af7e116757d5e0cff9db4240012f71b3afb97d399"

pub const fixed_proof: CompressedBulletproofProof =
  CompressedBulletproofProof {
    a: #"95ac68762afbf8c5568fb48debf002a31aabf2518b239cef8cc612ae7dd6ec131d0c3e985a5c3b0e52f16e9462549269",
    s: #"814c79c46748d8501a2788524b278bec3d584281971b7591f607e0ce5e7373d8b3f9d75fa46a4dd3266e6781d145273e",
    t1: #"a8bc006934a6c376cd4033a1896dbfcc84a30b1f37e624b482e984ac2599fa84a07190710af3085c481310269eda7c0d",
    t2: #"8d25c79ed70798559a77a089c4b1e6fac039d08ef6373349213e80ecfd430258b0e0a45fb5d2e612184f46e95c66e8dc",
    tau_x: 28291825364744530103343098544032203918954195350203102205130377804129027834259,
    mu: 28428554715664172146521463168079682041294897899552341165402410067086979951714,
    l_vec: [
      5605603917994629559912434201902996453923886537279506872072201362019956601226,
      1451481372776074711496431816468308158141130730749540375002085286452097035468,
      26811817106258260990434633231305855086134825800422320892985136061867585913369,
      17988199297189054246629680125254468266428636716263602879425123484299078286011,
      20086407454635628569596615060522184686614527555401231849572335042354966874046,
      36501350220284945797129513331616817091860256357205827943213412120112186445896,
      35336991859129111698424113946824106417488251416099133816102224156478284544469,
      32389336745525098467811648304448926899585338715383181779939580285324190604755,
    ],
    r_vec: [
      35432905321813618329293939689049018984631728821040511586717115433079947511880,
      21639733067643899126751284342548049027150817824212486368689266932583897686063,
      30398936604852618054331979556857469790151049067502541992035053229275888549442,
      50240375196878950257768148773718869348654135224312206381436860459255462765460,
      38696082894621322158084801649609823877521912472035426938554388285283050598430,
      28693985439553872488835648132039733263294702848296318412328302735366563217000,
      38907554239871273797195488295580494461293921520505513142549578323391330382746,
      5500940726837459295452785447332986994285777368697829077908359933269727751296,
    ],
  }

test bullet_fixed_proof_verifies() {
  verify(
    setup(8),
    g1.decompress(fixed_commitment),
    uncompress_proof(fixed_proof),
  )
}

test bullet_fixed_commitment() {
  g1.compress(commit_value(setup(8), 200, scalar.from_int(12345))) == fixed_commitment
}

/// Opening a commitment to only one value relies on nobody knowing the discrete
/// log of `h` to the base `g`, so `h` must stay the hashed point it is now.
test bullet_commitment_generators() {
  let vk = setup(1)
  and {
    g1.equal(commit_value(vk, 1, scalar.from_int(0)), g1.generator),
    g1.compress(commit_value(vk, 0, scalar.from_int(1))) == #"b8eddef35ecf9ca34e35bb6537b4fe8a9773eb13626a848077e98d0c616ef9309320eb59c0b47efc1e7dee71812336bf",
  }
}

/// The three `setup` tests go on to use the key, in a way that succeeds without
/// the check on `n`, so only that check can make them fail.
test setup_rejects_zero() fail {
  g1.equal(commit_value(setup(0), 1, scalar.from_int(0)), g1.generator)
}

test setup_rejects_negative() fail {
  g1.equal(commit_value(setup(-1), 1, scalar.from_int(0)), g1.generator)
}

test setup_rejects_above_max() fail {
  g1.equal(commit_value(setup(65), 1, scalar.from_int(0)), g1.generator)
}

/// `range_proof_fails_wrong_vector_length` does the same for `l_vec`.
test bullet_rejects_short_r_vec() {
  expect [_, ..rest] = fixed_proof.r_vec
  let short = CompressedBulletproofProof { ..fixed_proof, r_vec: rest }
  !verify(setup(8), g1.decompress(fixed_commitment), uncompress_proof(short))
}
