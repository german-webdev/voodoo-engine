"""Build a local alpha package from a previously built CLI. No signing or upload."""
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile


def package(profile="release"):
    release = Path("target") / profile
    output = Path("target/packages")
    output.mkdir(exist_ok=True)
    exe = release / ("voodoo.exe" if sys.platform == "win32" else "voodoo")
    version = subprocess.check_output([exe.resolve(), "--version"], text=True).split()[1]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-(?:alpha|beta|rc)\.[0-9]+)?", version):
        raise SystemExit("Unexpected version")
    if sys.platform == "win32":
        filename = output / f"voodoo-{version}-windows-x64.zip"
        with zipfile.ZipFile(filename, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(release / "voodoo.exe", "voodoo.exe")
            archive.write("tools/install.ps1", "install.ps1")
    else:
        filename = output / f"voodoo-{version}-amd64.deb"
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            dest = root / "usr/bin"
            dest.mkdir(parents=True)
            shutil.copy(release / "voodoo", dest / "voodoo")
            info = root / "DEBIAN"
            info.mkdir()
            (info / "control").write_text(
                f"Package: voodoo-engine\nVersion: {version.replace('-', '~')}\nArchitecture: amd64\n"
                "Maintainer: Voodoo Engine <125234299+german-webdev@users.noreply.github.com>\n"
                "Depends: libc6 (>= 2.35), libgcc-s1\nDescription: Voodoo HTTP download CLI\n")
            guard = info / "preinst"
            guard.write_text("""#!/bin/sh
set -eu
if [ "$1" = install ] && { [ -e /usr/bin/voodoo ] || [ -L /usr/bin/voodoo ] || command -v voodoo; }; then
    echo "Command conflict. Check /usr/bin/voodoo and PATH." >&2
    exit 1
fi
""")
            guard.chmod(0o755)
            subprocess.run(["dpkg-deb", "--build", "--root-owner-group", work, filename], check=True)
    return filename.resolve()


if __name__ == "__main__":
    print(package(*sys.argv[1:]))
