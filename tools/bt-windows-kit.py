"""Assemble a local-only, offline Hyper-V test kit. No installation or network."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


def pinned(path, digest):
    data = Path(path).read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError("unexpected dependency")
    return data


def package(executable, interpreter, runtime, wheel, destination):
    files = {"runtime/bt_trial.exe": Path(executable).read_bytes(),
             "runtime/bt_inspect.exe": Path(executable).with_name("bt_inspect.exe").read_bytes()}
    for name in (
        "bt_adapter.py bt_admission.py bt_client.py bt_readonly.py bt_seeding.py bt_discovery.py bt_exchange.py bt_policy.py bt_privacy.py bt_generate.py bt_isolated.py "
        "bt_recheck.py bt_resolve.py bt_screen.py bt_magnets.py bt_sources.py bt_strict.py bt_verify.py bt_wire.py "
        "bt_cycles.py bt_perf.py bt_perf_worker.py bt_perf_watch.py bt_drain.py process_usage.py "
        "bt_routes.py bt_network.py bt_idle.py bt_outage.py bt_retry_gap.py bt_recovery.py bt_utp.py bt_worker.py verify.py bt_windows.py bt_events.ps1 test_bt.py test_bt_strict.py"
    ).split():
        files["lab/" + name] = (Path(__file__).resolve().parents[1] / "lab" / name).read_bytes()
    with ZipFile(BytesIO(pinned(interpreter,
            "1ec066fb61ba5e8c73e29e048cd07c26850f74585e3a116005135b31b8004890"))) as archive:
        for name in archive.namelist():
            files["runtime/" + name] = archive.read(name)
    files["runtime/python313._pth"] = b"python313.zip\r\n.\r\n..\\lab\r\n"
    # The binding and the owner must see the same Microsoft CRT as Python.
    for name, digest in {
        "msvcp140.dll": "dc1a23807996fa7876a73df67568e1d447e11c100bdcd55bd93c16102b342264",
        "vcruntime140.dll": "79fff492268d30dd8a9b0d36ad40f9fb1128fe9c94f3b1fb5059f31a38584055",
        "vcruntime140_1.dll": "6355ae86da8aa1ae02abd22dec90ef1cf84157eb208312380674dfe056912a47",
    }.items():
        files["runtime/" + name] = pinned(Path(runtime) / name, digest)
    if Path(wheel).suffix == ".pyd":
        files["wheel/libtorrent/libtorrent.pyd"] = pinned(
            wheel, "41af8a1b7ae612d1ba04fd3ac8be57371e9f68e996d9991a41792e235ee10faf")
        print("Source-built Windows binding")
    else:
        with ZipFile(BytesIO(pinned(wheel,
                "1c281deb5049370c7d5f0e0c09ebaa736644db8be003878bb2f1314ef3b33e37"))) as archive:
            name = "libtorrent/__init__.cp313-win_amd64.pyd"
            files["wheel/" + name] = archive.read(name)
    with ZipFile(destination, "x") as archive:
        for name, value in sorted(files.items()):
            archive.writestr(ZipInfo(name), value, compress_type=ZIP_DEFLATED, compresslevel=2)
    print("Owner SHA256", sha256(files["runtime/bt_trial.exe"]).hexdigest())
    print("Kit SHA256", sha256(Path(destination).read_bytes()).hexdigest())


if __name__ == "__main__":
    package(*sys.argv[1:])
