"""Install only on disposable Actions runners. Never run on a developer workstation."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile
from package import package


def run(*cmd, expect=True, **kwargs):
    p = subprocess.run(cmd, **kwargs)
    if expect != (p.returncode == 0):
        raise SystemExit("Unexpected result from " + str(cmd[0]))
    return p


def check(ok):
    if not ok:
        raise SystemExit("Installation invariant failed")


if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
    raise SystemExit("Requires a disposable GitHub-hosted CI runner")

windows = sys.platform == "win32"
artifact = package("debug")
check(shutil.which("voodoo") is None)
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    outside = root / "outside"
    outside.mkdir()
    if windows:
        import winreg
        with zipfile.ZipFile(artifact) as archive:
            archive.extractall(root)
        powershell = shutil.which("powershell.exe")
        install = [powershell, "-NoProfile", "-File", root / "install.ps1"]
        uninstall = [*install, "-Uninstall"]
        binary = Path(os.environ["LOCALAPPDATA"]) / "VoodooEngine/voodoo.exe"
        lookup = [powershell, "-NoProfile", "-Command", "(Get-Command voodoo -ErrorAction Stop).Source"]
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            def path():
                try:
                    return winreg.QueryValueEx(key, "Path")[0]
                except FileNotFoundError:
                    return None
            before = path()
            source = root / "voodoo.exe"
            conflict = {**os.environ, "PATH": str(root) + ";" + os.environ["PATH"]}
            run(*install, env=conflict, expect=False, capture_output=True)
            check(not binary.exists() and path() == before)
            # Simulate the old build with a distinct byte identity. Only the original
            # package binary is executed, after recovery and update.
            original = source.read_bytes()
            source.write_bytes(original + b"previous")
            run(*install)
            installed = path()
            check(binary.read_bytes() == source.read_bytes())
            source.write_bytes(original)
            receipt = binary.parent / "install.json"
            state = json.loads(receipt.read_text(encoding="utf-8-sig"))
            state["previous"] = state["hash"]
            state["hash"] = hashlib.sha256(original).hexdigest()
            receipt.write_text(json.dumps(state), encoding="ascii")
            run(*install)
            check(path() == installed and source.read_bytes() == binary.read_bytes())
            check("previous" not in json.loads(receipt.read_text(encoding="utf-8-sig")))
    else:
        install = ["sudo", "dpkg", "--install", artifact]
        uninstall = ["sudo", "dpkg", "--purge", "voodoo-engine"]
        binary = Path("/usr/bin/voodoo")
        lookup = ["/bin/bash", "--noprofile", "--norc", "-c", "command -v voodoo"]
        run(*install)
        run(*install)

    def fresh():
        if windows:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                user = ";".join(p for p in (path() or "").split(";") if p.lower() == str(binary.parent).lower())
                return {**os.environ, "PATH": os.environ["SystemRoot"] + "\\System32;" + user}
        return {**os.environ, "PATH": "/usr/bin:/bin"}

    env = fresh()
    found = run(*lookup, cwd=outside, env=env, stdout=subprocess.PIPE, text=True)
    check(Path(found.stdout.strip()).samefile(binary))
    check(shutil.which("cargo", path=env["PATH"]) is None)
    if windows:
        run(powershell, "-NoProfile", "-Command", "voodoo --version", cwd=outside, env=env)
    else:
        run("/bin/bash", "--noprofile", "--norc", "-c", "voodoo --version", cwd=outside, env=env)
    if windows:
        run(sys.executable, "-B", "lab/http_cycle.py", binary, outside, env=env)
    else:
        run("sudo", "/usr/bin/unshare", "--net", "--", "/bin/sh", "-ec",
            '/usr/sbin/ip link set lo up\nexec /usr/bin/setpriv --reuid="$1" --regid="$2" --clear-groups '
            '--no-new-privs /usr/bin/python3 -B lab/http_cycle.py "$3" "$4"',
            "sh", str(os.getuid()), str(os.getgid()), binary, outside)
    profile = outside / ".voodoo/queue.db"
    previous = profile.read_bytes()
    result = outside / "large.bin"
    content = result.read_bytes()
    check(len(content) == 24 * 1024 * 1024)
    run(*uninstall)
    if windows:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            check(path() == before)
    check(result.read_bytes() == content and profile.read_bytes() == previous)
    check(not binary.exists() and shutil.which("voodoo", path=fresh()["PATH"]) is None)
    print("API-07 install, fresh terminal, update and uninstall passed")
