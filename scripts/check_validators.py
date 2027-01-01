#!/usr/bin/env python3
"""Run the compiled example validators on whole transactions.

The tests in validators/ call each validator's `spend` handler directly. The
ledger doesn't: it passes the compiled script one serialized `ScriptContext`.
This does the same with the scripts in plutus.json. Each `pub fn accepts_…` or
`pub fn rejects_…` in a validator's file returns a context, and its name says
what the script has to do with it.

Needs `aiken` on the PATH, and a plutus.json that matches the source (`aiken
build`). CI runs this; it takes no arguments. It prints each script's size, and
what it costs to accept a transaction.
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def aiken(*args):
    return subprocess.run(
        ["aiken", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8"
    )


def evaluate(code, *args):
    """Run compiled code, given as hex, on UPLC terms."""
    with tempfile.TemporaryDirectory() as folder:
        script = Path(folder) / "script.cbor"
        script.write_text(code)
        return aiken("uplc", "eval", "--cbor", str(script), *args)


def context(module, name):
    """A context function's result, as the UPLC term to pass to a script."""
    exported = aiken("export", "--module", module, "--name", name)
    if exported.returncode:
        sys.exit(f"Can't export {module}.{name}:\n{exported.stderr}")
    result = evaluate(json.loads(exported.stdout)["compiledCode"])
    if result.returncode:
        sys.exit(f"Can't evaluate {module}.{name}:\n{result.stderr}")
    return json.loads(result.stdout)["result"]


def main():
    blueprint = json.loads((ROOT / "plutus.json").read_text(encoding="utf-8"))
    scripts = {v["title"]: v["compiledCode"] for v in blueprint["validators"]}
    failed = False
    for path in sorted((ROOT / "validators").glob("*.ak")):
        module = path.stem
        code = scripts[f"{module}.{module}.spend"]
        names = re.findall(
            r"^pub fn ((?:accepts|rejects)_\w+)\(\)", path.read_text(encoding="utf-8"), re.M
        )
        # A script that rejects everything, or nothing, mustn't pass.
        if {name.split("_")[0] for name in names} != {"accepts", "rejects"}:
            sys.exit(f"{path.name} needs an accepts_ and a rejects_ context.")
        print(f"{module}: {len(code) // 2:,} bytes")
        for name in names:
            result = evaluate(code, context(module, name))
            accepted = result.returncode == 0
            # Aiken reports what a script cost even when it failed. Without that,
            # the script never ran.
            if not accepted and "\nCosts\n" not in result.stderr:
                sys.exit(f"Can't run {module} on {name}:\n{result.stderr}")
            ok = accepted == name.startswith("accepts_")
            failed |= not ok
            cost = ""
            if accepted:
                units = json.loads(result.stdout)
                cost = f" ({units['mem'] / 1e6:.2f}M memory, {units['cpu'] / 1e9:.2f}B CPU)"
            print(f"  {'ok  ' if ok else 'FAIL'} {name}{cost}")
            if not ok and not accepted:
                print(result.stderr)
    if failed:
        sys.exit("A compiled validator accepted or rejected the wrong transaction.")


if __name__ == "__main__":
    main()
