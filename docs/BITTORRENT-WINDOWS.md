# Windows libtorrent trial

Use the [Rust lab owner](BITTORRENT-RUST.md) and the [synthetic inventory](BITTORRENT-LAB.md) on dedicated, disposable Hyper-V guests. This trial changes no production code. Keep the [decision](BITTORRENT-DECISION.md) in force until all gates pass.

## Boundary

Use a separate generation 2 Windows 10 and Windows 11 desktop VM, x64, with a fixed local NTFS system volume. Remove every virtual NIC before boot. Keep Secure Boot enabled and use a vTPM for Windows 11. Never add a network adapter during the trial. Use a local test account with guest administrator rights for the transient ETW session. Use PowerShell Direct over the VM bus. Keep the guest free of other workloads and data. Do not mount host folders.

The [host supervisor](../tools/bt-windows.ps1) checks the selected VM by ID before staging, before running and after completion. The guest checks the platform, volume, interfaces and routes. The [observer](../lab/bt_windows.py) repeats the desktop, firmware, NTFS and route checks before and after each trace. Neither an environment flag nor an offline test proves isolation. A missing check blocks the trial.

The lab owns each fresh staging tree exclusively. The Rust owner creates a delete-on-close lease with sharing disabled and rejects reparse points, unexpected files and hard links. The native handle query checks link count before use. The owner holds the file handle for that query and keeps the lease until teardown. Nothing protects against a separate writer racing later opens. Keep the storage confinement capability disabled.

## Prepare locally

Start in a trusted checkout on Windows x64 with the locked dependency cache and Rust 1.94.1 MSVC. Use a fresh destination for the kit. Obtain the [CPython 3.13.11 x64 embedded archive](https://www.python.org/ftp/python/3.13.11/python-3.13.11-embed-amd64.zip), the [CPython 3.13 Windows x64 wheel](https://pypi.org/project/libtorrent/2.1.3/#files) and an authorized local directory containing the Microsoft x64 C++ runtime version 14.52.37025.0 (MSVCP140, VCRUNTIME140 and VCRUNTIME140_1). The [assembler](../tools/bt-windows-kit.py) checks their SHA-256 digests before extraction. It adds the lab directory to the embedded interpreter search path. The Python supervisor and worker also check the [native extension digest](BITTORRENT-STRICT.md). No system installation, package uploads or release assets.

Set `$pythonZip`, `$runtimeDir` and `$wheel` to those inputs. For a separate [source build](BITTORRENT-MSVC.md) pass its exact pinned extension instead of the wheel and choose a new kit filename. Keep the two results separate. Keep the host paths out of reports.

```powershell
$env:RUSTUP_TOOLCHAIN = 'stable'  # Check rustc -V first.
$env:CARGO_TARGET_DIR = Join-Path $PWD 'target/windows-trial'
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/user --remap-path-prefix=$PWD=/src -Cstrip=symbols"
cargo rustc --frozen -p ve-lab --example bt_trial -- -Cdebuginfo=0 -Clink-arg=/Brepro "-Clink-arg=/DEBUG:NONE"
cargo rustc --frozen -p ve-lab --example bt_inspect -- -Cdebuginfo=0 -Clink-arg=/Brepro "-Clink-arg=/DEBUG:NONE"
$owner = Join-Path $env:CARGO_TARGET_DIR 'debug/examples/bt_trial.exe'
$kit = Join-Path $env:CARGO_TARGET_DIR 'lab.zip'
python -B tools/bt-windows-kit.py $owner $pythonZip $runtimeDir $wheel $kit
```

Keep both executables in the same directory. The assembler takes the inspector from beside the owner. Record the printed owner and kit digests. Use the printed kit hash as `$digest`. Choose the disconnected VM's GUID as `$vmId` and provide its guest-only credential through a secure prompt or a local credential store. Start a separate run for each desktop.

```powershell
./tools/bt-windows.ps1 -VMId $vmId -Credential $credential -Kit $kit -SHA256 $digest
```

The supervisor copies the kit into a fresh guest directory, verifies the digest again, runs both offline suites and requires the four live controls before any candidate transfer. Keep diagnostics local. Discard the temporary kit, profiles and output with the disposable guest or restore its clean offline baseline after collecting aggregate results.

## Independent observer

Each case starts a private, file-backed ETW session before spawning the client. The reader matches process starts and exits for the Rust owner and its workers. It checks Winsock AFD socket creation by process and endpoint, connect and datagram target addresses, and independent kernel TCP and UDP traffic. The negative control uses an unbound socket in the disconnected guest. Require Winsock error 10051, both corresponding network-unreachable events and no packets. A loopback-bound source produced an address error on Windows 10 and did not verify route failure. A reference TCP refusal cannot substitute for UDP. The trace must stop without lost buffers or events.

A reset on pause can discard queued bytes in Winsock. The fixed seed now buffers coalesced frames. Only a reset between frames after serving a block on that connection counts as a peer disconnect. A partial frame still fails. Verify the rest of the transfer, worker exits and disk bytes independently. The observer covers the fixed socket paths exercised by this kit. It cannot provide general process containment or prove in-process callback drain.

## Admission

Require the exact control sets, 40 initial transfers, 20 restarts and 17 refusals. Each accepted transfer requires the independent wire transcript and exact bytes. A process failure, timeout, lost event, unobserved destination or missing worker exit invalidates the run. The reference tracker, uTP and DHT controls say nothing about candidate support for those transports. The BT-11 candidate matrix uses only the explicit TCP seed.

After the transfers the supervisor requires both [BT-01 source batches](BITTORRENT-RUST.md#source-inspection). The supervisor alone uses the loopback HTTPS fixture. For each batch require the inspector and 37 workers to exit successfully with no observed network destinations. On timeout discard the run and check for surviving workers before reusing the guest. Terminating a direct child does not establish process tree teardown.

After BT-01 require seven [delayed selections](BITTORRENT-RUST.md#delayed-selection) under the same network restrictions. Observe both process lifetimes separately for each magnet.

After BT-02 require all 28 [discovery and transport trials](BITTORRENT-RUST.md#discovery-and-transport). Trace IPv6 socket attempts and kernel destinations as well as IPv4. Only the public uTP and mixed trials permit the fixed loopback listener. Match the inbound test connection against the kernel accept event. For the worker's additional ephemeral TCP socket pair, require a loopback listener, a matching socket attempt, a kernel connect and the reverse accept in the same process. Only this pair's exact ports qualify for internal traffic.

Then require all 15 [transfer policy trials](BITTORRENT-RUST.md#transfer-policy). A private peer can receive a Windows reset when the owner retires the handle. Accept that termination only at a complete frame boundary after validating the extension handshake. Payload trials still require a served block before accepting a reset.

Require three [empty tracker trials](BITTORRENT-RUST.md#waiting-for-a-tracker-peer), one per format. Include the 30-second stall witness and a paused interval.

Require all 16 [read-only trials](BITTORRENT-RUST.md#explicit-read-only-seeding) after the policy matrix. Require two worker starts and exits for the five restart cases and one for the other cases. Keep the synthetic published result separate from the native staging grant. Require complete frames, the same approved destinations and zero modification or repair of a replaced result.

Run the [privacy trials](BITTORRENT-RUST.md#magnet-consent-and-parallel-transfers). Require an empty ETW destination set and no child process for 120 seconds. Require two child lifetimes and exact destinations for each concurrent transfer. Check the tracker and DHT topics independently. Attribute both Winsock attempts and kernel traffic to the corresponding ETW process start. Require two direct children in private then public launch order. Check the empty owner set and each worker's exact destinations separately. Keep process identifiers inside the trace reader.

Require all six [shutdown trials](BITTORRENT-RUST.md#shutdown-during-a-transfer) with the pinned CPython runtime. Use Win32 sharing violation 32 to distinguish an exclusive lease from an unrelated access denial.

Require all twelve [restart trials](BITTORRENT-RUST.md#recovery-across-owner-exit), each with two separately traced owners. Finish with fifteen [outage trials](BITTORRENT-RUST.md#losing-a-live-peer), including [upload across grants](BITTORRENT-RUST.md#upload-across-grants), manual pause and [storage exhaustion](BITTORRENT-RUST.md#pausing-during-an-outage). Inside the disconnected guest the launcher creates a fixed 160 MiB VHD in the new temporary profile. Initialize only the blank disk returned by mounting that file. Format its single partition as NTFS and create an empty `ve-scratch` directory. Dismount the image in the cleanup path. Never use a host volume or an existing disk for pressure tests. Require separate ETW evidence for the original transfer, the queued task and the new epoch. Also require three [initial stall cases](BITTORRENT-RUST.md#initial-stalls) per format. The fifteen interruptions and nine idle cases add at least 34 minutes per desktop.

In addition to the 16 read-only cases, require all five [owner restart
trials](BITTORRENT-RUST.md#restarting-the-rust-owner). Each new Rust process
gets a separate ETW trace. Require an empty owner destination set throughout,
an empty worker set on replacement and replay, and the original approved
tracker and peer for each active segment.

Require the [BT-10 command and API cases](BITTORRENT-RUST.md#bt-10-policy-through-the-lab-api-and-command)
by name. For the occupied checkpoint case check the silent successor
separately from the first worker's tracker and peer.

## Observations

The guests ran Windows 10 Enterprise Evaluation 22H2 build 19045.2006 and Windows 11 Enterprise Evaluation 26H2 build 26300.9457. Both used four virtual processors with 6 GiB and 8 GiB respectively and no network adapter. Retain the following failures when evaluating later attempts.

- Windows 10 rejected repeated logman provider options. Use one provider list. AFD creation completions lacked a protocol. Read it from the entry event instead.
- The standalone owner first failed to load VCRUNTIME140. Placing it beside the interpreter resolved that failure. Loading libtorrent succeeded, but preparing a session then crashed in MSVCP140 with the 14.29.30157.0 DLL and the embedded interpreter's 14.42 runtime. The trial now pins a matching runtime set. This observation does not isolate a particular upstream defect.
- Both desktops initially lost the seed on a reset after the subset. A peek followed by a read also failed on Windows 11. Separate header and body reads still failed on a 256 MiB transfer on Windows 10 and a hybrid magnet on Windows 11. The buffered reader tests cover coalescing, partial reads, truncation and reset timing.
- The default MSVC build differed across output directories. At 5a5f30a the two owner builds with the linker flags above had the same SHA-256, `7b7e6422902267408245e0530ed6ceac18aaa9298e0c16a66a91b47b14a309c8`. This is a local repeatability check. Neither the prebuilt libtorrent wheel nor the Microsoft runtime was rebuilt. The complete native build flags, transitive provenance and redistribution clearance remain open.

Record per-revision live results on [#31](https://github.com/german-webdev/voodoo-engine/issues/31). The [28feb8b results](https://github.com/german-webdev/voodoo-engine/pull/35#issuecomment-8176507250) cover BT-11 only. Keep the new source checks separate from the transfer counts.
