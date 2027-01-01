#!/usr/bin/env python3
"""Check that the converters still print the constants the Aiken tests use.

Runs each `*_snarkjs_to_aiken.py` script on the SnarkJS files in fixtures/ and
looks for its output in the test files and example validators, ignoring layout.
The Aiken tests verify those constants, so together they cover the path from SnarkJS's JSON to a
verified proof. CI runs this; it takes no arguments.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GROTH16 = "fixtures/groth16"
PLONK = "fixtures/plonk"
CLAIM = "fixtures/claim"

# (script and its arguments, Aiken file that holds the output)
CHECKS = [
    (
        f"groth16_snarkjs_to_aiken.py --vk {GROTH16}/verification_key.json"
        f" --proof {GROTH16}/proof.json --public {GROTH16}/public.json"
        " --vk-name snarkjs_groth_vkey --proof-name snarkjs_groth_proof"
        " --public-name snarkjs_groth_inputs",
        "lib/tests/groth_tests.ak",
    ),
    (
        f"plonk_snarkjs_to_aiken.py --vk {PLONK}/verification_key.json"
        f" --proof {PLONK}/proof.json --public {PLONK}/public.json"
        " --vk-name test_plonk_vkey --proof-name test_plonk_proof"
        " --public-name test_plonk_pub_inputs",
        "lib/tests/plonk_tests.ak",
    ),
    (
        # No --vk: the test compresses the SnarkJS key itself.
        f"plonk_snarkjs_to_aiken.py --compressed --proof {PLONK}/compressed/proof.json"
        " --proof-name test_compressed_plonk_proof",
        "lib/tests/plonk_compressed_tests.ak",
    ),
    # The validators build the public inputs themselves. Their tests compare those
    # with these constants.
    (
        f"groth16_snarkjs_to_aiken.py --vk {CLAIM}/groth16/verification_key.json"
        f" --proof {CLAIM}/groth16/proof.json --public {CLAIM}/groth16/public.json"
        " --vk-name vk --proof-name claim_proof --public-name claim_inputs",
        "validators/groth_claim.ak",
    ),
    (
        f"plonk_snarkjs_to_aiken.py --vk {CLAIM}/plonk/verification_key.json"
        f" --proof {CLAIM}/plonk/proof.json --public {CLAIM}/plonk/public.json"
        " --vk-name vk --proof-name claim_proof --public-name claim_inputs",
        "validators/plonk_claim.ak",
    ),
]


def normalize(source):
    """Drop whitespace and trailing commas, which `aiken fmt` adds and moves."""
    return re.sub(r",(?=[}\])])", "", re.sub(r"\s+", "", source))


def main():
    failed = False
    for command, path in CHECKS:
        script, *args = command.split()
        output = subprocess.run(
            [sys.executable, ROOT / "scripts" / script, *args],
            cwd=ROOT,
            check=True,
            stdout=subprocess.PIPE,  # stderr stays visible, so CI shows why one failed
            text=True,
        ).stdout
        tests = normalize((ROOT / path).read_text(encoding="utf-8"))
        for constant in output.split("\n\n"):
            name = constant.split()[2].rstrip(":")
            ok = normalize(constant) in tests
            failed |= not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name} ({script}, {path})")
    if failed:
        sys.exit("A converter's output no longer matches the constants in the Aiken files.")


if __name__ == "__main__":
    main()
