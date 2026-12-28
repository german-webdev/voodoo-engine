# Contract and format register

## Version 1 · local prototype

The Rust facade is exported by `voodoo-engine`. The mutable owner accepts API major 1. Clients generate a random request ID per intention and retry an uncertain result with the identical envelope. An existing receipt is checked before revision and task-version preconditions. Successful commands, including no-ops, have a durable receipt and revision. A pending effect can be queried with `wait_effect`. Timing out a wait leaves the effect intact.

A snapshot contains the profile incarnation and revision. Each event carries a full post-transaction snapshot with ordinal zero and completed effects. A client replaces its local view with each successive post-image. Poll `subscribe` from the last applied cursor. On `ResetRequired`, discard the view, take a fresh snapshot and resume from its cursor. The database retains 10,000 revisions. One subscription response accepts a lag of at most 1,024. Full snapshots trade storage for a simple replay model in this prototype. The serde encoding is internal. A stable CLI wire format has yet to be defined.

## Execution

The caller selects a trusted, existing, empty absolute profile directory for `Engine::create`. Use `Engine::open` on subsequent starts. The host supplies data and drives the owner. For each admitted task call `lease`, then `deliver` with that exact token and byte count. Call `poll` or `drain` and inspect the resulting task error as well as progress. Repeat until the committed count reaches the specified length. Call `finish` to verify and publish. Calling `finish` again cannot publish another copy. `inspect_local` is for the trusted host only.

Each read owns a unique task, generation, epoch, offset and lease ID. Submitted writes remain charged until the owner joins them. Pausing discards unsubmitted reads. A pending stop holds the admission slot through sync and commit. There is one worker per submitted block, with one outstanding block per task, 256 KiB per block and up to eight writer credits. The default is two. The normal ingress holds 256 envelopes and reserves a separate 32 for stop commands. Enqueueing alone gives no durable acceptance. Only a receipt from dispatch or submit acknowledges a command. Rate buckets accrue up to one second of credit.

Use `shutdown` and check its outcome. An incomplete shutdown retains ownership until a successful retry or drop. Drop waits for writer threads. SQLite transactions and final verification run synchronously. A deadline on the writer drain cannot interrupt a blocked OS call in the owner. The intended production async host boundary remains open.

## Storage schema 1

A private profile contains a locked owner file, queue.db and eight local output roots. SQLite user_version 1 contains a singleton state, replayable request receipts, effect outcomes and ordered changes. Each body is JSON followed by its SHA-256 checksum. These checks detect corruption and provide no authentication against an attacker able to rewrite the database. A future schema is refused. No migration or downgrade exists.

Each task owns a private stage named with its random ID. Its map is a contiguous prefix of individually hashed extents. A writer syncs each affected file before the owner commits the extent and event. Recovery verifies the bytes again, ignoring any uncommitted suffix. Externally altered or inaccessible data is quarantined. No automatic repair or zero-length restart is attempted. Each boot starts with no transfer lease.

Before publication the engine verifies size, whole digest and file identities, then commits the intended copy number and publication ID. Windows uses a pinned directory chain and a file-handle rename without replacement. Linux uses open directory descriptors and renameat2 with RENAME_NOREPLACE, followed by directory fsync. Recovery reconciles the stage and result. Only a verified target with the prior identity and no remaining payload can finish a prepared publication. Both objects or neither object require intervention. The publication and event commit together. Empty staging directories remain for inspection.

`RemoveRecord` retains data. Windows supports a separate one-use preview and confirmation for a single verified published file. Its lifetime is 30 seconds in the same process and revision. Final deletion uses the reverified exclusive handle. Tree, partial and non-Windows deletion are denied. Confirmation never survives a restart. Sensitive inputs live only in zeroizing process buffers. Only a random reference enters state. A missing reference blocks further transfer until fresh input and an explicit resume.
