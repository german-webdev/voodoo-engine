# Strict libtorrent admission trial

[W13a / #31](https://github.com/german-webdev/voodoo-engine/issues/31) remains open. The [deferred decision](BITTORRENT-DECISION.md) stands. This experiment evaluates a host validator and libtorrent-rasterbar 2.1.3 together. It adds no shipping dependency, command, storage format or permission.

## What changed

The [original probe](BITTORRENT-SCREEN.md) still calls the binding directly. On the same WSL setup it again accepted the hybrid with only the required top-level layer removed. The [new adapter](../lab/bt_adapter.py) reads at most 16 MiB plus one sentinel byte. For local inputs [inspection](../lab/bt_strict.py) finishes before loading native code, creating a session, connecting or opening the payload tree. It passes the same immutable bytes to `load_torrent_buffer`, then compares the original info span, full identities, logical paths, order and sizes to the native view before adding the torrent.

- Bound depth, nodes, expanded paths, trackers, files, payload and pieces. Require canonical integer and string encodings, sorted unique byte keys and exactly one complete object. Restrict this trial to portable ASCII names, a small field allowlist, explicit hybrid padding and no links or alternate names. Reject unsupported input. Some interoperable extensions and filenames fall outside this subset.
- Check v1 geometry and hybrid alignment against the ordered v2 tree. Verify required [BEP 52](https://www.bittorrent.org/beps/bep_0052.html) layers up to each file root, including the zero subtrees for incomplete levels. Accept repeated identical roots with consistent sizes. Empty files have no root. A file at most one piece needs no layer. Offline inspection cannot establish whether a well-formed hash describes the eventual payload.
- [Magnet resolution](../lab/bt_resolve.py) accepts only exact topics. Normalize equal repeats, reject conflicts, and check every full digest against the received info. The test explicitly approves one TCP seed. Request [BEP 9](https://www.bittorrent.org/beps/bep_0009.html) blocks in windows of at most eight. Accept out-of-order replies to outstanding requests and at most eight byte-identical duplicates per connection. Reject a conflicting or unsolicited block. Check every topic, then fetch the complete missing piece layers. Check reply coordinates, lengths, padding and roots. Retry within three connections and an eight-second metadata budget. Wrap the unchanged info with verified layers and apply local admission again. No unvalidated magnet or peer data goes to the native parser.
- The original Python trial refuses private metadata. Tracker entries remain inert in that trial. See the [separate Rust discovery trial](BITTORRENT-RUST.md#discovery-and-transport) for explicitly approved endpoints. The Python trial disables discovery, inbound connections and web seeds. The host chooses the middle logical file, waits for priority changes, resumes and explicitly supplies the seed. It pauses before expanding selection on the same handle. An early trial resumed before priorities settled and timed out. The current procedure waits for the priorities and permits reconnection from the same IP. It does not measure autonomous rediscovery.
- Before each resume check the priorities of every nonempty logical file. The seed checks the exact set of pieces requested before expansion, including both overlapping pieces for v1 `b.bin`. On restart the set may shrink if the selected data is already verified. Stream the selected file after pause. [Recheck](../lab/bt_recheck.py) the full staged tree against v1 pieces including padding and v2 block trees independently of the binding. The parent requires clean traced thread exits, the input digest, subset digest and exact final fixture bytes. The worker never publishes a file. Disposable process exit is the ownership boundary. The original Python probe has no in-process shutdown guarantee or adversarial filesystem confinement. See the [Rust adapter trial](BITTORRENT-RUST.md) for the later implementation of the lab traits.

## Reproduction

Run offline on each platform with Python 3.10 or later.

```sh
python -B lab/test_bt.py
python -B lab/test_bt_strict.py
```

The [desktop checks](../tools/desktop.py) include both. The independent corpus reader pins all 20 metainfo files and 46 topic inputs. The validator uses no fixture lookup. The live [driver](../lab/bt_admission.py) regenerates the same inventory, repeats the four [isolation controls](BITTORRENT-LAB.md#network-admission) and traces the actual worker. Each case uses a fresh temporary profile. Only a deliberate restart keeps the staged files. Never launch the worker directly.

Stage an unchanged [PyPI distribution](https://pypi.org/project/libtorrent/2.1.3/#files) before live trials. Use the existing CPython 3.10 x86-64 wheel and hash from [the screen](BITTORRENT-SCREEN.md#reproduction) on Ubuntu 22.04. Run the original screen separately as documented there. Run the new path with the same extracted directory.

```sh
bash tools/bt-strict.sh target/bt15/wheel
```

On native Ubuntu 24.04 x86-64 use CPython 3.12 and an empty staging directory. Confirm the temporary profile volume is ext4, record the OS and kernel, and require namespace creation, capability drop, route and trace controls to succeed. Without those controls stop the trial. Do not change host security settings.

```sh
wheel=libtorrent-2.1.3-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl
echo "ab98faefe0d2be0517767264099dec2baeee3814e2c87fa81bc9da510f0a7fc7  $wheel" | sha256sum -c -
python3 -B -m zipfile -e "$wheel" target/bt31/wheel
readelf -d target/bt31/wheel/libtorrent/*.so
bash tools/bt-strict.sh target/bt31/wheel
```

Both Linux launch paths pin the extension hash as well. The Linux probe needs libutil, pthread, dl, libstdc++, libm, libgcc_s, libc and the x86-64 loader according to both ELF headers. CPython 3.12 has only static inspection here.

On Windows 10 and 11 x64 use NTFS and CPython 3.13 for the following static package check. Use a developer shell with dumpbin. This does not start a client.

```powershell
$wheel = 'libtorrent-2.1.3-cp313-cp313-win_amd64.whl'
if ((Get-FileHash $wheel).Hash -ne '1c281deb5049370c7d5f0e0c09ebaa736644db8be003878bb2f1314ef3b33e37') { throw 'wheel mismatch' }
python -B -m zipfile -e $wheel target/bt31/win
$module = 'target/bt31/win/libtorrent/__init__.cp313-win_amd64.pyd'
if ((Get-FileHash $module).Hash -ne '685dd66d501205b33e6aa70006e49ef8582e572ff0fec9fdf578216958d98ad7') { throw 'module mismatch' }
dumpbin /dependents $module
```

The PE imports Python 3.13, MSVCP140, VCRUNTIME140 and VCRUNTIME140_1, the Universal CRT and Windows system libraries including Winsock and Crypt32. The wheels declare BSD. Compiler flags, embedded components, transitive notices, reproducible source builds, redistribution clearance, clean installation and updates remain unverified. No Android ABI or device evidence follows from these artifacts.

## Evidence and remaining gates

| Target | Observations | Admission |
| --- | --- | --- |
| Windows 10 x64 NTFS | No isolated native runner available | Missing |
| Windows 11 x64 NTFS | Offline Python 3.13.11 checks and PE inspection only | Missing |
| Ubuntu 24.04 x64 ext4 | CPython 3.12 wheel hash and ELF inspection only | Missing |
| Ubuntu 22.04 x64 under WSL | CPython 3.10.12 with the pinned 2.1.3 extension, loopback and strace | Supplemental only |

WSL controls observed 2, 2, 2 and 4 destinations. Only the reference clients exercised private trackers, uTP and DHT. The new candidate used an explicit TCP seed. The worker trace allowed only that endpoint and local kernel route queries. No external route was present.

- Both `ve-set` and `ve-edge` completed all ten open inputs each. These include v1 hex and Base32, v2-only and every hybrid topic combination in the inventory. All ten edge cases completed again after truncating the tail to one piece and starting a new process. Each restarted transfer requested 17 blocks.
- For each of the five edge magnets needing proofs, the seed dropped the first request, corrupted the next reply and served the correct proof on retry. Payload requests followed the good proof. Each restart acquired a fresh proof.
- The six 64 MiB inputs (metainfo and canonical magnet per format) and both 256 MiB v1 inputs completed with 4,096 and 16,384 blocks respectively. These are individual correctness runs. No performance score.
- Both v2 and hybrid transfers with no required layer succeeded after removing the empty layer dictionary. In total 30 inputs completed on first launch, plus ten restarts.
- Seventeen negative cases stopped without payload. They covered cancellation, persistent wrong and short proofs, forged info, wrong metadata index and size, two topic conflicts, trailing data, duplicate info, missing and corrupt layers, missing root, inconsistent tree, padding, order and an unsafe name. The [offline tests](../lab/test_bt_strict.py) also exercise limits, path aliases, repeated roots, optional layers, selection identity and independent failures of either hash family.

These results describe the original Python trial. The [Rust trial](BITTORRENT-RUST.md) adds a separate Ubuntu 24.04 sequence. The [disconnected Windows trial](BITTORRENT-WINDOWS.md) adds separate native network and worker observation for the Rust owner. Require blocked TCP and UDP controls, exact destinations, all thread exits and the same byte and fault checks before admitting a run.

These Python-only observations provide no mandatory desktop admission. Keep BT-01 through BT-10 and PERF-07 gated. Private failover, consent, transport changes, stalls, bounded upload, read-only seeding, restart policy, storage grants and native teardown under load remain unqualified. The [decision criteria](BITTORRENT-DECISION.md#conditions-for-reconsideration) still require the per-target 20-run scenarios, five 30-minute interruption runs, release dependency evidence and independent review before #17.
