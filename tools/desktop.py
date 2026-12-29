"""Run desktop verification after the explicit dependency preparation step."""
from pathlib import Path
import hashlib
import platform
import re
import subprocess
import sys
import tempfile


def run(*args):
    subprocess.run(args, check=True)


print(platform.system(), platform.release(), platform.machine(),
      "lock", hashlib.sha256(Path("Cargo.lock").read_bytes()).hexdigest(), flush=True)
run("rustc", "-Vv")
run("cargo", "fmt", "--all", "--", "--check")
run("cargo", "clippy", "--workspace", "--all-targets", "--frozen", "--", "-D", "warnings")
run("cargo", "clippy", "--frozen", "-p", "ve-lab", "--examples", "--features", "lab-metrics",
    "--", "-D", "warnings")
run(sys.executable, "-B", "lab/test_qualification.py")
run(sys.executable, "-B", "lab/test_bt.py")
run(sys.executable, "-B", "lab/test_bt_strict.py")
for features in ([], ["--no-default-features"]):
    run("cargo", "build", "--workspace", "--frozen", *features)
    tests = subprocess.run(["cargo", "test", "--workspace", "--frozen", *features],
                           stdout=subprocess.PIPE, text=True)
    print(tests.stdout, flush=True)
    tests.check_returncode()
    passed = re.findall(r"^test (\S+) \.\.\. ok$", tests.stdout, re.MULTILINE)
    for check in [f"{area}{i:02}_" for area in ("api", "fs") for i in range(1, 7)] + ["sec01_", "api04_permutations_", "references"]:
        if not any(check in name for name in passed):
            raise SystemExit("Missing test evidence for " + check)
run("cargo", "build", "--frozen", "-p", "voodoo-engine", "--no-default-features")
run(sys.executable, "lab/verify.py")
exe = "target/debug/ve-lab" + (".exe" if sys.platform == "win32" else "")
run(sys.executable, "lab/cycle.py", exe, "--kinds", "small")
run(sys.executable, "lab/cycle.py", exe, "--crash", "--kinds", "file", "tree")

cli = "target/debug/voodoo" + (".exe" if sys.platform == "win32" else "")
run(sys.executable, "-B", "lab/resume.py", cli)

run(sys.executable, "-B", "lab/ranges.py", cli)
with tempfile.TemporaryDirectory() as work:
    run(sys.executable, "-B", "lab/qualify.py", cli, str(Path(work)/"smoke.csv"), "--smoke")
