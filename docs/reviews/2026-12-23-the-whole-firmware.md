# Design review, 2026-12-23

Range: `121bb67..a09c594`, the whole project. The first design review of Cardea.

Process: limina's `docs/reviews/README.md`. The reviewers and verifiers read code and ran nothing, so each finding is a hypothesis until it is reproduced.

| | Finding | Kind | Severity | Verdict | Outcome |
|---|---|---|---|---|---|
| O1 | CloseEvent can still halt the firmware without memory: `Slots::retain` collects infallibly, and the lint does not ban `collect` | bug | medium | confirmed | fixed in df04cbc |
| O2 | FreePool returns pages with their memory attributes still set: the reset is a call each free path must remember | bug | medium | confirmed | fixed in 8fda970 |
| O3 | The multiple-protocol services are transactions built in the ABI layer, and running out of memory breaks them silently | bug | medium | confirmed | fixed in d5a56ac |
| O4 | `This` is still followed for GOP, and a file handle's private state sits in memory the image holds | mismatch | low | partly | GOP in 09a1dd0; a reused file handle is an exception in `REVIEW.md` (3a6b196) |
| O5 | The promise that no DMA lands after a request returns is dropped when a reset is not acknowledged | mismatch | low | confirmed | Cardea's half in 23cdc4d; libkrun's is in limina's backlog |
| O6 | A variable store with a damaged header is refused on every boot, with no recovery, and with a TPM that can become a reset loop | mismatch | low | partly | documented in f0cc8f8 and in limina |
| O7 | The firmware design document still describes a different variable store, and the crate list is out of date | mismatch | low | confirmed | fixed in f0cc8f8 and in limina |
| O8 | Code that production never uses is hidden by a bring-up `allow(dead_code)` | cleanup | low | confirmed | fixed in 761d8ac |
| A1 | A full TCG event log makes every LoadImage fail; edk2 lets the image load | bug | medium | confirmed | fixed in 8d7f2e1 |
| A2 | The Secure Boot variables have no policy, so the state recorded in PCR 7 can be forged across boots | mismatch | medium | confirmed | agreed: a name policy in the store, for the names edk2 makes read-only and the key variables |
| A3 | Authenticated variables need signature checks at runtime, where the design allows no heap | design-change | medium | confirmed | agreed as a rule for Secure Boot: the verifier allocates only from a fixed arena of its own in runtime memory, or not at all |
| A4 | The store format has no room for an atomic commit, and the documents disagree about whether it will | design-change | medium | partly | agreed: two halves within the present 256 KiB; the store is not enlarged |
| A5 | The VMM's extra kernel arguments are added after everything has been measured | design-change | low | partly | agreed as a rule: the kernel stub measures the appended arguments (PCR 9), the firmware does not; whether they may be added under Secure Boot is decided with it |
| A6 | Each driver must remember to reset its device for the OS, in its own code and in a central list | design-change | low | confirmed | agreed: the transport owns the reset, after the drivers' last work |
| A7 | A crate-wide `allow(dead_code)` left from bring-up hides unused code and settings nothing varies | cleanup | low | confirmed | fixed in 761d8ac |
| T1 | Install/UninstallMultipleProtocolInterfaces are not all-or-nothing: a failed uninstall can destroy the handle, and low memory can report success for work not done | bug | medium | confirmed | fixed in d5a56ac |
| T2 | The memory attributes table is published before it is recorded, so a notification that allocates runtime memory leaves the OS a freed table | bug | low | confirmed | fixed in 3e65416 |
| T3 | GOP SetMode writes through the caller's `This` without looking it up, the pattern REVIEW.md lists as closed | mismatch | medium | confirmed | fixed in 09a1dd0 |
| T4 | The boot manager halts the machine when a returned image leaves no memory, and REVIEW.md records only 'before any image runs' | mismatch | low | partly | documented in 3a6b196 |
| T5 | Deliberate differences from the specification and edk2 are missing from the exceptions list | mismatch | low | partly | documented in 3a6b196 |
| T6 | The heap keeps serving after ExitBootServices, and 'runtime code never allocates' is only a comment | design-change | low | confirmed | agreed: the allocator refuses once boot services have ended, with a serial line |
| T7 | `unsafe` and `static mut` live outside the places CLAUDE.md allows, and the lint does not hold the list | mismatch | low | partly | fixed in a6d7355 |
| T8 | A crate-wide dead_code allowance hides unused functions, and several documents no longer match the code | cleanup | low | confirmed | fixed in 761d8ac, efa53c0 and f0cc8f8 |

## Overall

I read the code at a09c594, compared it with the edk2 checkout and the libkrun worktree, and ran nothing.

**The overall design does not need to change.** The split between a thin ABI layer and host-tested crates is right, and the crates that own a table closed their classes by construction. What still recurs is in the firmware glue, where a rule depends on each call site remembering it.

Fixed defects, grouped by cause:

1. **A pointer or handle from an image, trusted.** Closed for handles, events and registrations (generation-checked keys), BlockIo, DiskIo and SimpleFileSystem (index lookup), and console mode (a write-only copy). Still open for GOP `SetMode`, and only partly closed for file handles (finding 4).
2. **An allocation that halts.** The clippy list bans many methods but not `Iterator::collect`. One reachable call remains (finding 1). The conversion to fallible allocation also added a new shape, where running out of memory reads as a normal answer or leaves half a transaction (finding 3).
3. **Upkeep repeated at each call site** (memory attributes on free, the attributes table refresh). It belongs to no listed risky pattern, though it breaks `CLAUDE.md`'s "never another cleanup call at one more site". It already has a hole (finding 2).
4. **Lifetimes and DMA.** The virtqueue crate models them well, but the last step, a reset that is not acknowledged, is dropped (finding 5).
5. **A refusal that destroys.** Fixed for the variable store, but with no way to recover (finding 6).
6. **Counts and chains, FSInfo, duplicate variables, RVA against file offset, fixed MMIO instructions, x18.** Each was fixed in one owner (a crate, `mmio.rs`, the `keeping_x18` table). I found no second site that bypasses that owner, but I did not re-audit the FAT and PE internals.

**What holds up:**
- Key encoding, slot generations and order in the handle database.
- Partition containment and the single path to the disk in `blockdev`.
- Used-ring validation and the dead state in `virtqueue`.
- `Out`/`InOut` and the optional-pointer rule in `abi.rs`. I read every entry point in `bs.rs`, `image.rs`, `fs.rs`, `block.rs`, `runtime.rs`, `tcg.rs`, `gpu.rs`, `console.rs`, `rng.rs` and `memattr.rs` against it.
- `Exit` honoured only for the innermost image.

**Suggested additions to REVIEW.md's risky patterns:** "upkeep a caller must remember after a state change", and "out of memory reported as an answer".

**Not covered.** **Not read, or read only in part:**
- The FAT, PE, TPM, gfx, fdt, acpi and devpath internals, `machine.rs`, `logo.rs` and `gfxcon.rs`. For FAT, TPM, PE, varstore and mmu I read only the parts the findings cite.
- The Kani proofs (apart from those in `virtqueue` and `handles`) and most of the fuzz targets.
- FAT cache coherence when an image writes the same partition through BlockIo.

**Would need a run:**
- Finding 1: a starved `CloseEvent` case in `harness/hostile`.
- Finding 2: a `FreePool` variant of `memory_attributes_read_back_what_was_set`.
- Finding 3: multi-protocol install and uninstall cases, both starved and with a failing last pair.
- Finding 4: a forged-`This` GOP case. `run.sh` would need a display device if it has none; I did not check.
- Finding 6: a boot of a stock Fedora disk with a TPM and a store whose signature is damaged.

I did not measure how often a real loader sets attributes on pool memory. Events and protocols an image leaves behind when it exits stay registered. I did not check edk2 for this, so it is not reported as a finding.

### O1. CloseEvent can still halt the firmware without memory: `Slots::retain` collects infallibly, and the lint does not ban `collect`

Reviewer: bug, medium. Verifier: **confirmed**, bug, medium.

**Evidence.** crates/handles/src/lib.rs:286-291: `retain` builds `let gone: Vec<K> = ... .collect()`, an infallible allocation. It is reached from an image's call: firmware/src/efi/bs.rs:243-245 (`close_event`) -> firmware/src/efi/events.rs:44-49 (`close`) -> crates/handles/src/db.rs:447-449 (`forget_event`) -> `retain`. clippy.toml's `disallowed-methods` lists `Extend::extend`, `slice::to_vec` and others, but not `Iterator::collect`, so the guard for REVIEW.md's pattern "An allocation that halts" (0730ecd) cannot see it. Search: grep for `.collect(` over crates/*/src and firmware/src. Outside tests, the other allocating hits are boot-time or between images (bootmgr, bds.rs:44/57, input.rs:77, partition/gpt.rs:179), and those in tpm/eventlog.rs:398 and hash.rs:329 build the fixed-size `Banks`. The hostile case `starved_handle_services_survive` (harness/hostile/src/main.rs, CloseEvent near line 598) closes an event with no registration, so nothing is collected and it passes.

**Scenario.** An image calls RegisterProtocolNotify on an event, takes all free memory, then calls CloseEvent. `collect` finds one matching registration and must allocate. The allocation fails, `handle_alloc_error` runs, and the machine halts instead of the service answering.

**Recommendation.** Remove in place, without a list: walk `order` by index, or use `order.retain` while clearing slots, since `free` already has its capacity reserved. Then close the class by adding `core::iter::Iterator::collect` to clippy.toml, with an `expect` at the boot-time sites and the two `Banks` collects. Check `.clone()` on `Vec` and the stable sorts the same way. Add a starved CloseEvent case with a registration to the hostile loader, and a sabotage entry.

**Verifier.** crates/handles/src/lib.rs:286-291 collects the doomed keys into a Vec with the infallible `collect`. An image reaches it through bs.rs `close_event` -> efi/events.rs:44-49 -> db.rs `forget_event` -> `retain`. One matching registration is enough to force an allocation; with none, `collect` allocates nothing. clippy.toml lists `Extend::extend`, `to_vec` and others, but not `Iterator::collect`. The hostile case `starved_handle_services_survive` (harness/hostile/src/main.rs:570-602) closes an event with no RegisterProtocolNotify, so it cannot catch this. The sabotage sweep already has 'the handle list may collect infallibly' for another site in db.rs, so the project treats this as a defect. My grep of `.collect` over crates/*/src and firmware/src found no other allocating site on an image's call path: bootmgr, bds and input are boot-time, and eventlog.rs:398 and hash.rs:329 build the fixed-size `Banks`. No exception in REVIEW.md covers it.

### O2. FreePool returns pages with their memory attributes still set: the reset is a call each free path must remember

Reviewer: bug, medium. Verifier: **confirmed**, bug, medium.

**Evidence.** firmware/src/memattr.rs:7-9 promises that "freed pages lose theirs, so the firmware never hands out memory that faults". The reset is `memattr::released`, called only from `mem::free_pages` and `mem::free_image_pages` (firmware/src/mem.rs:234-245). A pool block over 2 KiB is whole pages, and `Memory::free_pool` returns them with `self.map.free(...)` directly (mem.rs:179-181). `free_pool` in bs.rs:167-171 adds only `refresh()`. A grep for `released(` shows the definition and those two calls and no others. The page count can also disagree: `MemoryMap::free` rounds runtime types up to 64 KiB granules (crates/memmap/src/lib.rs:519-527), while `released` is given the caller's unrounded `pages`. `memattr::refresh()` has the same shape: four calls in bs.rs (74, 83, 160, 169), none on the LoadImage path, although peload.rs:38-45 allocates runtime code for runtime drivers. edk2 applies its protection policy inside the pool free itself (MdeModulePkg/Core/Dxe/Mem/Pool.c:624). The hostile case and the sabotage entry cover FreePages only.

**Scenario.** An image allocates 8 KiB of pool, sets an interior page read-only or no-access through EFI_MEMORY_ATTRIBUTE_PROTOCOL, and calls FreePool. The page returns to conventional memory still protected. The next allocation that gets it, whether the firmware's heap, a page table or another image, takes a data abort on its first write, and the exception handler halts the boot.

**Recommendation.** Give the map one mutator. Only one function should be able to return pages to `CONVENTIONAL_MEMORY`. It should get back from `MemoryMap::free` the extent really freed (after granule rounding) as a must-use value, and only the attribute reset should consume that value. Page frees, pool frees and `Pages::drop` then share one path. Trigger the attributes-table refresh from the same place, keyed on the runtime regions changing. Start with a failing hostile case that repeats `memory_attributes_read_back_what_was_set` with AllocatePool and FreePool.

**Verifier.** `Memory::free_pool` returns whole-page blocks with `self.map.free(...)` (firmware/src/mem.rs, the `h.class == u32::MAX` branch). `free_pool` in mem.rs and bs.rs:167-171 never calls `memattr::released`; grep shows only its definition and the calls at mem.rs:236 and 243. An 8 KiB pool request takes three pages, so an image can protect an aligned interior page. FreePool still succeeds because only the first page's header is written, and the protected page goes back to conventional memory. That breaks the promise at memattr.rs:7-9. The rounding gap is also real: `MemoryMap::free` rounds runtime types to granules, while `released` gets the caller's unrounded page count. The LoadImage path has no `refresh()`, but that only leaves the attributes table stale until the next AllocatePages, FreePages, AllocatePool or FreePool. The hostile case (main.rs:719-812) and the sabotage entry cover FreePages only. edk2's CoreFreePoolPagesI does apply its protection policy after a pool free.

**Verifier's recommendation.** As proposed, but keep an explicit exception for the page-table allocator (`Live::free` in memattr.rs). It bypasses the attribute reset on purpose, because the reset would re-enter it.

### O3. The multiple-protocol services are transactions built in the ABI layer, and running out of memory breaks them silently

Reviewer: bug, medium. Verifier: **confirmed**, bug, medium.

**Evidence.** firmware/src/efi/bs.rs. (a) `collect_pairs` (913-928) does `break` when `push` fails, so the caller's list is cut short, and both services then return SUCCESS for the pairs that were kept. More than 15 pairs are also cut short silently (`Pairs` has 31 slots, line 773). (b) In `install_multiple_protocol_interfaces` (834-852), when `install` succeeds and `push(&mut done)` fails, the interface just installed is not in `done` and is not rolled back. (c) In `uninstall_multiple_protocol_interfaces` (899-909), when `uninstall` succeeds and `push(&mut removed)` fails, that interface is never put back. (d) The uninstall rollback reinstalls on the old handle. If the handle's last protocol was removed, its key is dead (db.rs:311-312), so every reinstall fails and the error is discarded at bs.rs:905. edk2 has weakness (d) too (Hand/Handle.c:844-857), but not (a) to (c), since it re-walks the argument list and keeps no copy. edk2 also raises to TPL_NOTIFY around the whole install (Handle.c:530), whereas Cardea signals between pairs (bs.rs:843). The related shape is out of memory read as absence: `handles_with` returns an empty list (firmware/src/efi/handles.rs:85-91), so LocateDevicePath answers NOT_FOUND.

**Scenario.** An image that has used up the heap calls InstallMultipleProtocolInterfaces with two pairs. The first `push` fails, nothing is installed, the handle stays null, and the call returns SUCCESS. Separately, with memory available: a handle holds only protocol A, and UninstallMultiple(A, B) is called where B is not installed. A and the handle are gone, although the answer says nothing changed.

**Recommendation.** Move both operations into `cardea-handles` as `install_many` and `uninstall_many`. Reserve and validate every pair first (duplicates, interface match, held opens), then commit without any step that can fail. The rollback paths disappear, and the host tests, the fuzz target and a refusing allocator can reach the logic. `collect_pairs` should return a `Result` and refuse a list with no terminator in its slots. Make `handles_with` return its error, so LocateDevicePath and LoadImage answer OUT_OF_RESOURCES.

**Verifier.** All four parts hold in firmware/src/efi/bs.rs. (a) `collect_pairs` breaks when `push` fails and returns the shortened list. With an empty list, install does `handle.set(h)` with a null handle and returns SUCCESS, and uninstall also returns SUCCESS. `Pairs` has 31 slots, so a 16th pair is dropped silently. (b) In install, `handles::install` runs before `push(&mut done)`, so a failed push leaves that interface out of the rollback. (c) In uninstall, `uninstall(...).is_err() || push(...).is_err()` loses the interface just removed. (d) db.rs `uninstall` removes a handle with no protocols left, so rollback installs on a dead key, gets NoSuchHandle and discards it. This one needs no memory shortage. edk2 re-walks its argument list and raises to TPL_NOTIFY for install (Hand/Handle.c); it shares (d). `handles_with` turning out-of-memory into an empty list is a documented choice (handles.rs:85, 'an exhausted heap reads as none'), but LocateDevicePath then answers NOT_FOUND, which is wrong. No hostile case covers the multiple-protocol services when starved.

### O4. `This` is still followed for GOP, and a file handle's private state sits in memory the image holds

Reviewer: mismatch, medium. Verifier: **partly**, mismatch, low.

**Evidence.** REVIEW.md's first risky pattern says the class is closed by looking a value up in a table of what was handed out. GOP `set_mode` only checks for null, then does `&mut *(this as *mut Gop)` and writes `info` and `mode` through it (firmware/src/virtio/gpu.rs:434-448, 402-407). The protocol is the first field of a larger struct (192-198), so those writes land past a copied protocol. For files, `handle()` does look the address up (firmware/src/fs.rs:237-245), but the looked-up `FileHandle` keeps `vol` and `file: Option<File>` directly behind the `file::Protocol` the image holds (90-95), and reads them back on every call. BlockIo's geometry was moved out of image-visible memory for exactly this reason (block.rs:4-8). `handle<'a>` is also a safe function that returns `&'a mut` with a lifetime the caller picks. File keys are addresses, so a stale handle becomes valid again when the heap reuses the address. That is noted in a comment (fs.rs:85-88) but not in REVIEW.md's exceptions, and it differs from CLAUDE.md's "a key that fails on its own". The hostile loader has forged-`This` cases for BlockIo and SimpleFileSystem, and none for GOP.

**Scenario.** An image wraps GOP by copying the protocol structure onto its stack and calls SetMode with its copy as `This`. The firmware writes the mode and its information over whatever follows the copy, corrupting the image's stack. The real `Mode` structure still describes the old resolution.

**Recommendation.** There is one GOP, so keep its box or pointer in the `GPU` global, update that, and refuse any other `This`. For files, hand out only the protocol structure and keep `{vol, File}` in the `OPEN` table beside the address, so nothing the image can write is read back. Record the address-reuse case in REVIEW.md's exceptions, or give each handle an address that is not reused during the boot. Add a forged-GOP hostile case.

**Verifier.** The GOP half holds. `set_mode` (firmware/src/virtio/gpu.rs:434-448) checks only for null, casts `this` to `*mut Gop` and writes `info` and `mode` past the protocol structure. A copied protocol therefore has the memory after it overwritten, and the real Mode goes stale. REVIEW.md's first pattern says to look the value up; there is no recorded exception and no GOP hostile case. The file half is overstated. `handle()` (fs.rs:237-245) already looks the address up in `OPEN`, so a forged or copied `This` is refused. The state behind it is private memory past the public structure, unlike BlockIo's `Media`, which is a public structure. Only an image writing outside the object it was given reaches it, and CLAUDE.md trusts callers about where they point. Address reuse is stated in the comment at fs.rs:85-88, though not in REVIEW.md. The caller-chosen lifetime on `handle<'a>` is real but a local quality matter. Low, because it needs an image that wraps GOP and passes its own copy as `This`.

**Verifier's recommendation.** Keep the installed GOP's pointer in the `GPU` global, update the mode through it, refuse any other `This`, and add a forged-GOP hostile case. For files, record the address reuse in REVIEW.md's exceptions; moving `{vol, File}` into the `OPEN` table is optional hardening.

### O5. The promise that no DMA lands after a request returns is dropped when a reset is not acknowledged

Reviewer: mismatch, low. Verifier: **confirmed**, mismatch, low.

**Evidence.** crates/virtqueue/src/lib.rs:13-18 and 330-333 say a request returns only once the device completed it or was reset, so no DMA can land in a lent buffer. `Device::reset` returns false when the device never acknowledged (49-51), but `kill` discards that result (261-265) and the request returns. The buffers are then stack variables (gpu.rs:203-209, blk.rs:104-116) or the caller's memory. The input shutdown also ignores the result and frees the event buffers (firmware/src/virtio/input.rs:203-208, `queue.shutdown()` and then the drop of `events`), although virtio/mod.rs:309-311 says nothing may free memory that a device which ignored its reset could still write. The types do not help: `Buf::raw` is a safe function that takes any address (lib.rs:134-143), and blk.rs, marked `#![forbid(unsafe_code)]`, uses it at line 110 although its callers hold real slices. On the other side, libkrun's virtio-gpu `reset` queues `Deactivate`, returns true and does not wait for the worker (third_party/libkrun/src/devices/src/virtio/gpu/device.rs:630-643), so for that device even an acknowledged reset does not mean it is quiet. virtio-blk joins its worker (block/device.rs:490-499).

**Scenario.** A GPU command takes longer than 30 seconds because the host is stalled. The queue times out, writes the reset, and returns. libkrun's GPU worker then finishes the command and writes its response into the firmware's stack, where another frame now lives.

**Recommendation.** Carry the outcome in the type: `kill` keeps whether the reset was acknowledged. If it was not, stop loudly rather than return borrowed memory, since a panic is the stated behaviour when memory safety cannot be kept. Make the input shutdown leak the events unless the reset was acknowledged. Build block buffers with `Buf::device_reads` and `Buf::device_writes` from slices, and remove `Buf::raw` or mark it `unsafe`. In libkrun, make the GPU reset wait until the worker has left the queue.

**Verifier.** `kill` (crates/virtqueue/src/lib.rs:261-265) discards `dev.reset()`'s result, although the crate documentation (13-18) and `request`'s comment promise that no DMA lands after the call returns. `Transport::reset` does return false after one second without an acknowledgement. The lent buffers are stack variables in gpu.rs `command` and blk.rs `rw`. In input.rs `shutdown`, `k.queue.shutdown()` ignores the result and `events` is then dropped, against the comment on `Queue::shutdown` in virtio/mod.rs. `Buf::raw` is a safe function and blk.rs uses it although `read` and `write` hold slices. libkrun's virtio-gpu `reset` sends `Deactivate`, kicks the worker and returns true without waiting, while virtio-blk joins its worker. So a GPU command stalled past 30 seconds can still write its response after an acknowledged reset. It takes a stalled or broken host, and the VMM is trusted in intent, so low is right.

**Verifier's recommendation.** As proposed, but stop loudly only in the request path (`kill`). `RESET_TIMEOUT_US` in virtio/mod.rs deliberately reports and abandons an unacknowledged reset on the ExitBootServices path, so there the input buffers should be leaked rather than the boot stopped. The Cardea change alone does not close the GPU scenario; libkrun's GPU reset must also wait for the worker to leave the queue.

### O6. A variable store with a damaged header is refused on every boot, with no recovery, and with a TPM that can become a reset loop

Reviewer: mismatch, medium. Verifier: **partly**, mismatch, low.

**Evidence.** `open_window` leaves a store it cannot parse untouched and runs the boot on RAM (firmware/src/vars.rs:43-61, 76-89). `open_or_format` formats only an erased or blank store (crates/varstore/src/lib.rs:638-649). This is the ed9c34f fix. The only report is a line on the serial port. limina's design document still describes the old behaviour as the recovery: "the firmware then rejects the header and formats a new store. Today that costs one more fallback boot" (docs/design/efi-vars.md, Mechanism section). The same document explains what RAM-only variables do to a Fedora guest with a TPM: shim's fallback resets after recreating the boot entry, and "Volatile variables turn that into a reset loop" (its Why section). The RAM store is freshly allocated and formatted on each boot, so it does not survive the reset.

**Scenario.** A VM's `efi.vars` has one bad byte in its signature, state or Size field, after host file damage or a bad edit. Each boot refuses it and starts with no variables. shim runs fallback, which writes BootOrder to RAM and resets because a TPM is present. The next boot does the same. The guest never starts, and the only explanation is on a serial line the user does not see.

**Recommendation.** Keep the rule that the firmware never wipes a store, and add a recovery owned by the VMM. limina can check the store header before boot, move a damaged file aside as `efi.vars.damaged`, start a fresh one and tell the user. This needs the owner's choice of where the check lives. Update efi-vars.md to say what Cardea does. The run that settles the loop is a stock Fedora disk with a TPM and a store whose signature byte was changed.

**Verifier.** The behaviour is as described: `open_window` (firmware/src/vars.rs) leaves an unparsable store untouched and runs on a fresh RAM store each boot, and `open_or_format` formats only an erased or blank one. But it is already recorded, with the same remedy. limina's docs/hardening-backlog.md has the section 'A store Cardea cannot parse leaves the VM on RAM variables for good' (added in 88ebc902). It names the permanent RAM-only boots, the TPM reset loop and the serial-only message, and it owes a user-visible notice plus a reset that moves the file aside. Not wiping the store is a deliberate decision (REVIEW.md, 'A refusal that destroys'). What is new is that docs/design/efi-vars.md still says the firmware rejects the header and formats a new store, which is false for Cardea. The trigger is also narrow: ordinary variable writes and reclaim start at the first record and never touch the header, so it takes outside damage to the file. The loop itself is inferred from the design document and has not been observed.

**Verifier's recommendation.** Correct the Mechanism section of efi-vars.md and point it to the backlog entry; do the recovery work under that entry. To settle the loop, boot a stock Fedora disk with a TPM and a store whose signature byte was changed.

### O7. The firmware design document still describes a different variable store, and the crate list is out of date

Reviewer: mismatch, low. Verifier: **confirmed**, mismatch, low.

**Evidence.** docs/design/firmware-and-acpi.md contradicts itself and the code. Under Opportunities it says today's store is edk2's, that "a torn write reformats it", and that ours is "a format limina can read and edit offline, two-slot atomic commit". Under The UEFI implementation it says "limina converts an existing edk2 store to ours on first boot". Phase 3 of the same file says there is no migration because the store is bit-compatible with edk2's layout, which is what the code does (crates/varstore/src/lib.rs:4-24). The surface list also names "DevicePath (+ to-text)" and a console driver. A search for to_text, to-text and totext in firmware, crates and harness finds nothing, and `ID_CONSOLE` appears only at its definition (firmware/src/virtio/mod.rs:56) while the other device ids are matched in devices.rs:21-41. efi-vars.md still names `ArmVirtKrun` and `KrunEfiVarsPei`. Cardea's README layout table lists 11 crates and leaves out acpi, bounds, fallible, fdt, memmap, time and virtqueue.

**Scenario.** Someone planning Secure Boot reads that the store commits atomically in two slots and builds on it. The store is edk2's emulated layout, written in place through a mapped file, and a torn update of enrolled keys is still an open problem.

**Recommendation.** Rewrite the variable-store paragraphs to describe the store as it is, and put the two-slot commit under phase 4 as work not done. Move to-text and virtio-console to a "not built" list. Rewrite efi-vars.md for Cardea. Add the seven missing crates to the README.

**Verifier.** docs/design/firmware-and-acpi.md says under Opportunities that a torn write reformats the store, which Cardea does not do. Its 'Variable store migration' paragraph says limina converts an edk2 store to ours on first boot, while phase 3 says there is no migration because the store is bit-compatible. The surface list names 'DevicePath (+ to-text)' and a console driver; a case-insensitive search for to-text and totext in Cardea finds nothing, and `ID_CONSOLE` appears only at its definition (virtio/mod.rs:56). efi-vars.md still names `ArmVirtKrun` and `KrunEfiVarsPei`. The README layout table lists 11 of the 18 crates and misses acpi, bounds, fallible, fdt, memmap, time and virtqueue. The scenario is weaker than stated: the two-slot store sits under 'Opportunities', the same bullet correctly says today's layout is edk2's with no fault-tolerant write, and docs/hardening-backlog.md describes the remaining torn-write gaps and says to settle them before Secure Boot.

**Verifier's recommendation.** As proposed. When rewriting the store paragraphs, link the hardening-backlog entry on crash safety instead of restating it.

### O8. Code that production never uses is hidden by a bring-up `allow(dead_code)`

Reviewer: cleanup, low. Verifier: **confirmed**, cleanup, low.

**Evidence.** firmware/src/main.rs:8-9 allows dead code for the whole firmware, with the reason "Bring-up: the UEFI core lands ahead of the drivers", which is no longer true. Behind it are functions with no caller found by grep: `events::exists` (efi/events.rs:51), `tables::config_table` (efi/tables.rs:132), `tcg::log_bytes` (tcg.rs:486) and `Queue::release` (virtio/mod.rs:318). `talc` is a firmware dependency (firmware/Cargo.toml:36) that no `.rs` file names. In the crates, `VarStore::set_limits` (crates/varstore/src/lib.rs:681) has no caller at all, tests included. `fat::MountOptions` (crates/fat/src/fs.rs:37-51) is only ever passed as its default, by the firmware (fs.rs:170) and the fuzz targets, so its `cache_bytes` and `read_only` settings never vary there. `blockdev::RamDisk` (lib.rs:408-452) and `virtqueue::Queue::is_live` (238) are public API used only by tests and fuzz targets.

**Scenario.** A driver path stops being called after a refactor, for example a shutdown hook. The compiler would normally report it, but the blanket allow hides it. An unused allocator crate also stays in the shipped licence and audit surface.

**Recommendation.** Remove the crate-wide allow and delete what the compiler then reports, keeping a narrow `expect` with a reason where a register constant is documentation. Drop `talc`. Remove `set_limits`. Replace `MountOptions` with constants until something varies them. Put `RamDisk` behind a test-support feature or in the fuzz support crate.

**Verifier.** firmware/src/main.rs:8-9 has a crate-wide `#![allow(dead_code)]` with a bring-up reason. Grep finds only the definitions of `events::exists` (efi/events.rs:51), `tables::config_table` (efi/tables.rs:132), `tcg::log_bytes` (tcg.rs:486) and the virtio `Queue::release`; the `.release()` calls in gpu.rs are `Gpu::release`. `talc` appears in firmware/Cargo.toml:36 and in no `.rs` file. `VarStore::set_limits` has no caller. Every `FileSystem::mount` in the firmware, tests, harness and fuzz targets passes `MountOptions::default()`. `RamDisk` and virtqueue's `is_live` are used only by tests and fuzz targets.

**Verifier's recommendation.** Remove the crate-wide allow, `talc`, `set_limits`, `MountOptions` and the uncalled functions. `is_live` can stay, since the virtqueue fuzz target checks the dead-queue property through it; moving `RamDisk` to test support is optional.

## Ahead

The shape holds and does not need restructuring now. One defect should be fixed soon. Three design decisions should be taken before Secure Boot or a measured UKI is started.

All evidence was read at a09c594 (checkout clean). edk2 was read in limina's `third_party/edk2`. Nothing was built or run.

**What holds up**
- **Block devices.** They go through one host-tested table that owns geometry and bounds. A new disk type needs a `Backend` impl plus replacing the `VirtioBlk` type parameter named in firmware/src/block.rs:67.
- **Policy in crates.** The boot manager, measured-boot sequence, handles, events and memory map are in host-tested crates. The device match in firmware/src/devices.rs is thin.
- **Protocols.** A new protocol touches its own module plus `handles::install_many`.
- **Waits.** Virtio requests, virtio resets and every TIS step I read have a time limit. The PL011 transmit wait (firmware/src/serial.rs:24) has none.
- **Hot paths.**
  - BlockIo reads take short linear lookups and one lock, with no heap allocation and no formatting on success. DiskIo allocates one bounce block, for unaligned transfers only.
  - Display flushes are coalesced to one a frame.
  - `memattr::refresh` hashes the runtime regions on each image allocation or free, only once the table is installed.
  - `File.Read` builds a full `FileInfo`, name allocation included, just to ask whether the handle is a directory (fs.rs:418). That is small, and I did not raise it.

**What does not hold up**
- A full TCG event log blocks every image load, where edk2 deliberately does not.
- The Secure Boot variable names have no policy, so what PCR 7 records can be forged today.
- The variable services and the store format both need a decision before keys live in them.

**Not covered.** - **Not read in full:** crates/gfx, devpath, partition, pe, mmu, memmap, handles, acpi and fdt; the FAT write paths; most of the fuzz targets, the sabotage sweep and the hostile cases.
- **Needs a run:**
  - The log-full finding, best shown by a new host test in crates/tpm/tests/measured_boot.rs, then a boot with a TPM and an oversized BootOrder.
  - The PCR 7 finding, by a hostile-harness case that deletes and rewrites `SecureBoot`, then a second boot.
  - Whether a stock GRUB boot comes near 64 KiB of events; I have no measurement.
- **Not checked:** how systemd-stub and the Linux EFI stub measure load options. The extra-bootargs finding claims only what Cardea does.
- **Performance:** hot-path costs were judged from the code, not measured.

### A1. A full TCG event log makes every LoadImage fail; edk2 lets the image load

Reviewer: bug, high. Verifier: **confirmed**, bug, medium.

**Evidence.** crates/tpm/src/tcg2.rs:551-578: `measure_image` returns `LogFull` when the PCR was extended but the log had no room (tcg2.rs:70-72, 102). firmware/src/tcg.rs:238-245 turns any error into a refusal, and firmware/src/efi/image.rs:268 propagates it with `?`, so LoadImage answers VOLUME_FULL. The log is a fixed 64 KiB (tcg.rs:56) and takes nothing more once it overflows (crates/tpm/src/eventlog.rs:247-259). A full 32 KiB final-events table gives the same error (eventlog.rs:290-294). The oracle differs: edk2 SecurityPkg/Library/DxeTpm2MeasureBootLib/DxeTpm2MeasureBootLib.c:494-501 maps EFI_VOLUME_FULL to EFI_SUCCESS 'in order not to block the image load'. REVIEW.md does not list the difference. `grep -rnE 'LogFull|VolumeFull|LogError::Full' crates/tpm firmware/src harness` finds no test of `measure_image` with a full log; the same search does find the log's own full-log test at eventlog.rs:807.

**Scenario.** The first ReadyToBoot measures each `Boot####` once per appearance in BootOrder, with its whole data (tcg2.rs:490-515). An OS with a TPM writes one Boot0001 of about 8 KB of optional data and a BootOrder naming it nine times. That passes 64 KiB, `ready_to_boot` only prints a message, and then every LoadImage fails, including the default loader and an installer ISO. The variables are in the persistent store, so every later boot fails too. Without malice, a loader that logs enough events through HashLogExtendEvent before loading the next image reaches the same end.

**Recommendation.** In `MeasuredBoot::measure_image`, treat `LogFull` as success: the PCR was extended and the log is already marked truncated. Keep refusing on TPM errors and on an unmeasurable image. Start with a failing host test that fills the log and then measures an application, and add a sabotage entry.

**Verifier.** The chain holds at a09c594. crates/tpm/src/eventlog.rs:247-259 makes a full log refuse every later event, after the extend (measure_digests extends first, then logs). crates/tpm/src/tcg2.rs:98-105 maps that to LogFull. measure_image (tcg2.rs:551-578) returns it, firmware/src/tcg.rs:238-245 turns any error into a refusal, and firmware/src/efi/image.rs:268 propagates it with `?`. edk2's DxeTpm2MeasureBootLib.c, after HashLogExtendEvent in Tcg2MeasurePeImage, turns EFI_VOLUME_FULL into EFI_SUCCESS 'in order not to block the image load'. limina's edk2 build linked that library (ArmVirtKrun.dsc:360). The persistent scenario is reachable: ready_to_boot (tcg2.rs:490-515) measures each BootOrder entry without removing duplicates, and a variable may be about 8 KB (Limits, max_variable_size 0x2000), so nine appearances of one entry exceed 64 KiB. firmware/src/bds.rs:73 runs this before any LoadImage, so every option on every boot fails. The full-log test (eventlog.rs:807) stops at the log; no test calls measure_image with a full log, and REVIEW.md lists no exception. The doc comment at tcg2.rs:545-550 says a log error blocks the load, so the code does what it says, but it claims to follow edk2's handler and does not. Severity is medium, not high: it needs a TPM VM and either odd or hostile boot variables written by guest root, or an unusually chatty loader. The damage is that VM's own boot, with no escalation. It does persist, and docs/hardening-backlog.md:326-334 says there is no lever to reset efi.vars.

**Verifier's recommendation.** As proposed: only LogFull counts as success, and only in measure_image. HashLogExtendEvent must keep answering VOLUME_FULL to callers. Correct the doc comment at tcg2.rs:545-550 too. Cover both the full main log and the full final-events table in the test.

### A2. The Secure Boot variables have no policy, so the state recorded in PCR 7 can be forged across boots

Reviewer: mismatch, medium. Verifier: **confirmed**, mismatch, medium.

**Evidence.** crates/varstore/src/stores.rs:92-123 and lib.rs:1092-1168 decide on attributes, size and phase, never on the name. `grep -rnE 'SetupMode|\bPK\b|SecureBoot|KEK' crates/varstore crates/bootmgr firmware/src harness` finds only the constants at crates/bootmgr/src/lib.rs:300-301 and their test. Those globals are constants (SecureBoot=0, SetupMode=1), and a failed publish is only noted (lib.rs:308-316). `secure_boot_policy` then measures whatever the store answers (tcg2.rs:434-459). edk2 makes SecureBoot and SetupMode read-only and gives PK and KEK required attributes (MdeModulePkg/Library/VarCheckUefiLib/VarCheckUefiLibNullClass.c:425-478), linked in ArmVirtPkg/ArmVirtKrun.dsc:346. It also answers INVALID_PARAMETER for PK, KEK, db or dbx without the authenticated attribute (SecurityPkg/Library/AuthVariableLib/AuthService.c:592-600). The recorded exception in REVIEW.md covers only authenticated writes.

**Scenario.** (1) A boot-time image deletes the volatile `SecureBoot`, which stores.rs:106-108 allows, then writes a non-volatile `SecureBoot`=1. On every later boot the publish is refused because the name is in the NV store (stores.rs:118-119). The OS then reads Secure Boot as on, and PCR 7 records it. (2) Linux root writes `PK` or `db` as plain NV variables. They are accepted and measured into PCR 7 while SetupMode stays 1. When Cardea gains Secure Boot, those unauthenticated records are already in deployed stores and look like enrolled keys.

**Recommendation.** Add a name policy in `Stores::set`, host-tested: the firmware-owned globals are read-only to callers; PK, KEK, db, dbx and dbt without the authenticated attribute are INVALID_PARAMETER. Give the firmware its own write path, and have it remove an NV record that shadows a firmware-owned name. Do this before Secure Boot, so no store collects such records.

**Verifier.** Stores::set (crates/varstore/src/stores.rs:92-123) and VarStore::set never look at the name. Scenario 1 traces through. At boot time a delete of the volatile SecureBoot goes to the volatile store and succeeds. A non-volatile SecureBoot=1 is then accepted because in_volatile is false. On the next boot publish_globals (crates/bootmgr/src/lib.rs:308-316) writes the volatile one, gets InvalidParameter from the in_nv branch, and only notes it. `variable()` then reads the NV value, which secure_boot_policy (tcg2.rs:434-459) measures into PCR 7. The runtime OS cannot do this directly, because the volatile record exists and is unwritable then; it needs a boot-time image, which guest root can arrange. Scenario 2 also holds: a plain NV PK or db write passes. edk2 refuses both after EndOfDxe: VarCheckLib.c:634-645 answers WRITE_PROTECTED for read-only names and INVALID_PARAMETER for wrong attributes, with the table in VarCheckUefiLibNullClass.c, linked at ArmVirtKrun.dsc:346. One citation is weaker than presented: AuthService.c:592-600 is linked only with SECURE_BOOT_ENABLE (ArmVirt.dsc.inc:162-171), which ArmVirtKrun does not use. So in the replaced firmware PK and KEK were guarded by VarCheck, and db/dbx are not shown to have been guarded. The REVIEW.md exception covers authenticated writes only. Impact today is limited, since Cardea enforces no Secure Boot.

**Verifier's recommendation.** As proposed, but limit 'read-only to callers' to the names edk2 marks so: SecureBoot, SetupMode, SignatureSupport, the *Default variables and VendorKeys, plus AuditMode and DeployedMode by the specification. The rest of GLOBALS includes PlatformLang and Timeout, which callers may write. Answer WRITE_PROTECTED for the read-only names, as edk2 does.

### A3. Authenticated variables need signature checks at runtime, where the design allows no heap

Reviewer: design-change, medium. Verifier: **confirmed**, design-change, medium.

**Evidence.** firmware/src/runtime.rs:8-10 and firmware/src/vars.rs:11-13: nothing on the variable paths may use the heap after ExitBootServices, because it is boot-services memory. All authenticated writes are refused in `Request::decode` (crates/varstore/src/lib.rs:224-226), and records are written with a zero timestamp (lib.rs:1056-1057). `Stores::set` takes no verifier. `Limits::max_auth_variable_size` exists but is never read (lib.rs:393, 403). firmware-and-acpi.md lists authenticated variables, db/dbx/KEK/PK and LoadImage verification under 'Later' without addressing this. The image side is closer: crates/pe already parses certificates (src/authenticode.rs:97), and `image::load` is the one place all loads pass (firmware/src/efi/image.rs:260-305).

**Scenario.** Secure Boot is added with an ordinary X.509/RSA crate that allocates. Boot-time enrolment works. Then the OS updates `dbx` through SetVariable at runtime, and the verifier allocates from memory Linux has reclaimed, which corrupts the guest. Found late, this forces a change of crypto library or of the runtime memory layout.

**Recommendation.** Owner decision, written into firmware-and-acpi.md before any Secure Boot code. Choose one: a verifier that never allocates; a fixed arena in runtime-services data used only by the verifier; or authenticated writes accepted only before ExitBootServices, with runtime updates staged. Then make verification a step between decoding and writing that yields a 'verified payload' value, the only thing the store accepts for an authenticated attribute.

**Verifier.** firmware/src/runtime.rs:6-10 and vars.rs:11-13 state the no-heap rule. The global allocator (firmware/src/mem.rs, `Allocator`) hands out BOOT_SERVICES_DATA with no check for the runtime phase, so a verifier that allocates after ExitBootServices would write into memory the OS has reclaimed, silently. Request::decode refuses every authenticated write (crates/varstore/src/lib.rs, the AUTH_ATTRIBUTES check), header() leaves the timestamp zero, and a grep finds max_auth_variable_size only at its definition and default (lib.rs:393, 403). firmware-and-acpi.md lists Secure Boot under 'Later' and in phase 4 without mentioning runtime verification, and the hardening backlog raises only the store's crash safety. Nothing is wrong today; this is a decision to take before Secure Boot work starts. edk2 meets the same problem with its fixed runtime arena (CryptoPkg/Library/BaseCryptLib/SysCall/RuntimeMemAllocation.c), which supports the second option.

**Verifier's recommendation.** As proposed, but prefer the non-allocating verifier or the fixed runtime arena. Accepting authenticated writes only before ExitBootServices would stop the OS from updating dbx through SetVariable at runtime, and staging needs a mechanism of its own. Separately, making the global allocator refuse once boot services have ended would turn any such mistake into a loud stop.

### A4. The store format has no room for an atomic commit, and the documents disagree about whether it will

Reviewer: design-change, medium. Verifier: **partly**, design-change, medium.

**Evidence.** docs/design/firmware-and-acpi.md promises a store with 'two-slot atomic commit, Secure Boot ready' under Opportunities, but phase 3 of the same file says the store is bit-compatible with edk2's. In the code, reclaim and the full-store path are not crash-safe (crates/varstore/src/lib.rs:1223-1255, 1308-1377). limina's docs/hardening-backlog.md already owns that gap and says to settle it before Secure Boot ships. The layout is fixed on both sides: `VarStore::format` takes the whole window (lib.rs:584-595), and libkrun refuses any file that is not exactly 256 KiB (src/libkrun/src/vmm/builder.rs:2562-2570). docs/design/efi-vars.md still says the firmware reformats a store with a bad header; Cardea leaves it untouched (firmware/src/vars.rs:43-61).

**Scenario.** Secure Boot ships on the current layout. The store fills, a write triggers reclaim, and the worker is killed between moving two records. The chain breaks in the middle and every later record, enrolled keys and MOK state included, is lost. Adding a second slot then means migrating stores that already hold keys.

**Recommendation.** Decide now, while stores hold only boot entries. One option needs no libkrun change: use the header's `Size` field to keep the live store in one half of the existing 256 KiB window. Reclaim writes the compacted copy to the other half with a generation and checksum, and the higher valid generation wins at open. A checksum also covers the writeback-order gap, which fences cannot. The cost is half the capacity and a one-time compaction of existing stores. Correct firmware-and-acpi.md and efi-vars.md to match.

**Verifier.** The facts hold. firmware-and-acpi.md promises a two-slot atomic commit under Opportunities, still says limina converts the edk2 store ('Variable store migration'), and in phase 3 says there is no migration because the store is bit-compatible. efi-vars.md still describes KrunEfiVarsPei and says a store with a bad header is formatted, while firmware/src/vars.rs:43-61 leaves it untouched. reclaim_in_place slides records with copy_within, and its comment says it is not crash-safe; a kill in the middle can break the record chain. libkrun's efi_vars_region refuses a file that is not exactly EFI_VARS_SIZE. VarStore::open accepts a Size smaller than the window, so a half-window store is possible. Two corrections. First, the crash-safety gap is not new: docs/hardening-backlog.md:308-324 records both the reclaim and the writeback-order gap, with 'Settle both before Secure Boot ships'. What is new is the contradiction between documents and the layout proposal. Second, the claim that a checksum also covers the writeback-order gap is wrong as described. Ordinary updates append to the live half in place and flip state bits, so a checksum over the half is stale after the first write. It validates only a freshly compacted copy.

**Verifier's recommendation.** Correct the two documents now as a cleanup. Put the two-half layout to the owner as the way to close the reclaim gap. For host power loss, state a separate mechanism: a checksum per record, or a full copy-and-switch on every write. In either case the generation switch must be the last write, and the VMM may need to msync, since the firmware cannot order writeback.

### A5. The VMM's extra kernel arguments are added after everything has been measured

Reviewer: design-change, low. Verifier: **partly**, design-change, low.

**Evidence.** firmware/src/efi/image.rs:385 calls `add_kernel_args` in StartImage, after `load` measured the image (image.rs:268). image.rs:433-476 replaces the loaded image's options for any image with an arm64 Linux header and makes no TPM measurement. The only trace is a serial line (image.rs:475). firmware-and-acpi.md describes the append but not what it means for measurement.

**Scenario.** A UKI guest embeds its command line so that it is measured and fixed. If its stub starts the inner kernel through LoadImage and StartImage, and the VM has `serial_console = both`, Cardea appends `console=` arguments to that command line. The firmware's event log says nothing about it, so a verifier comparing the log with the UKI sees no difference while the kernel ran with other arguments.

**Recommendation.** Decide the rule before measured UKIs are supported. The simplest is to have `MeasuredBoot` measure the appended text as its own event before the kernel starts, and to skip the append if that fails. Alternatively, do not append once Secure Boot is on. Record the choice in REVIEW.md.

**Verifier.** The mechanism is as described: load measures the image (firmware/src/efi/image.rs:268), then start_image calls add_kernel_args, which replaces the options of an arm64 Linux image and makes no measurement of its own. The stated harm does not hold for a Linux kernel whose EFI stub measures its options. In the kernel tree, efi_convert_cmdline measures LOADED_IMAGE::LoadOptions into PCR 9 through EFI_TCG2_PROTOCOL.HashLogExtendEvent before using it (third_party/linux drivers/firmware/efi/libstub/efi-stub-helper.c:344-346). That runs after StartImage, so it covers the final text, including the appended arguments, and it lands in Cardea's own event log. So 'the event log says nothing about it' and 'the only trace is a serial line' are wrong there: a verifier sees the change in PCR 9. What remains is that PCR 4 (and PCR 11, if a policy is sealed to the UKI alone) does not move, and that a kernel without that stub code leaves no record. The setting is off by default and comes from the VMM, which CLAUDE.md trusts in intent. Whether a given UKI stub starts its inner kernel through StartImage was not checked.

**Verifier's recommendation.** No firmware measurement is needed for kernels whose stub measures its options; a second event would duplicate it. Record in REVIEW.md that the appended arguments are measured by the kernel's stub in PCR 9 and not by the firmware, and decide with Secure Boot whether the append is still allowed when it is on.

### A6. Each driver must remember to reset its device for the OS, in its own code and in a central list

Reviewer: design-change, low. Verifier: **confirmed**, design-change, low.

**Evidence.** firmware/src/devices.rs:21-41 binds drivers, and a separate hand-written list at devices.rs:54-59 shuts them down. The TPM has its own ExitBootServices handler (firmware/src/tcg.rs:191-197, 248-258). `virtio::Queue` has no Drop and relies on `shutdown` being called (firmware/src/virtio/mod.rs:309-315). Failure paths repeat the duty and miss it in places: firmware/src/virtio/blk.rs:68 returns without a reset when queue setup fails after negotiation, and firmware/src/block.rs:305-307 drops a live disk without a reset when `add_disk` runs out of memory. CLAUDE.md's test for such a fix is 'whether a future call site can still get it wrong'.

**Scenario.** A virtio-net or virtio-console driver is added with receive buffers posted, and its line in `exit_boot_services` is forgotten. The boot looks fine. After ExitBootServices the OS reuses those pages, and the next packet or keystroke is written into kernel memory until the OS driver resets the device.

**Recommendation.** Make the transport own the obligation: `Transport::negotiate` records the device in one table, and the ExitBootServices handler resets everything in it after drivers do any last work, such as the GPU's final frame. A new driver is then covered without a list entry, and the early-return paths above are closed too.

**Verifier.** firmware/src/devices.rs:21-41 binds drivers and :54-59 is a separate hand-written shutdown list; nothing ties the two together. virtio::Queue has no Drop. A future driver with posted receive buffers that is missing from the list would leave the device able to write into memory the OS has reclaimed, which is the case CLAUDE.md's lifetime rule describes. All four current virtio drivers are in the list, so there is no defect today. The two missed resets are real but harmless as they stand. At firmware/src/virtio/blk.rs:68, Transport::queue returns None before it programs any ring address or sets QUEUE_READY, so the device has nothing to write to. At firmware/src/block.rs:305-307, a disk dropped after an add_disk failure has no request in flight, because requests are synchronous. The other drivers (gpu, input, rng) do reset when queue setup fails, so blk is the inconsistent one. The TPM's own handler is not an instance of the problem: it has measurements to make and a locality to give up, not a virtio reset.

**Verifier's recommendation.** As proposed for the virtio devices; leave the TPM handler alone. Keep the ordering explicit: GPU shutdown shows its last frame before its reset (firmware/src/virtio/gpu.rs:640-651), so the table-wide reset must run after that. The two early-return resets can be fixed now as a small cleanup.

### A7. A crate-wide `allow(dead_code)` left from bring-up hides unused code and settings nothing varies

Reviewer: cleanup, low. Verifier: **confirmed**, cleanup, low.

**Evidence.** firmware/src/main.rs:8-9 allows dead code for the whole firmware, with a comment saying the UEFI core lands ahead of its drivers. A search over crates, firmware, fuzz and harness finds only the definition of each of these: `tcg::log_bytes` (firmware/src/tcg.rs:486), `peload::authenticode` (firmware/src/peload.rs:104), `ID_NET` and `ID_CONSOLE` (firmware/src/virtio/mod.rs:54, 56). The same search finds the callers of `unhashable_active_banks`, so it works. `talc` is a dependency (firmware/Cargo.toml:36) that no source file names. In the store, `set_limits` has no caller at all (crates/varstore/src/lib.rs:681), and `get_into` and `header_format` are called only by tests and fuzzing (lib.rs:884, 664).

**Scenario.** A guard or driver hook that stops being called produces no warning, so a lost call in the firmware crate, which has no host tests, goes unnoticed. The unused limits suggest the store's sizes are configurable when nothing configures them.

**Recommendation.** Remove the crate-wide allow and delete what the compiler then reports, or give a kept item its own `expect` with a reason. Drop `talc`. Make the store's limits constants until something varies them, and move the test-only accessors behind `cfg(any(test, fuzzing))`.

**Verifier.** firmware/src/main.rs:8-9 has the crate-wide allow(dead_code). A search of all .rs, .toml and .py files finds only the definitions of tcg::log_bytes (tcg.rs:486), peload::authenticode (peload.rs:104), ID_NET and ID_CONSOLE (virtio/mod.rs:54, 56), and VarStore::set_limits (varstore lib.rs:681); the same search does find the callers of unhashable_active_banks. talc appears only in Cargo.toml:77, firmware/Cargo.toml:36 and Cargo.lock; the global allocator is the firmware's own (firmware/src/mem.rs:445). header_format is called only by tests, and get_into only by tests and fuzz/fuzz_targets/varstore_ops.rs:149. The recommendation has one flaw: the pre-commit hook and CLAUDE.md check the fuzz workspace with plain `cargo check --manifest-path fuzz/Cargo.toml --bins`, which does not set cfg(fuzzing). Putting get_into behind cfg(any(test, fuzzing)) would therefore break that check.

**Verifier's recommendation.** Remove the crate-wide allow, delete what the compiler reports, drop talc, and remove set_limits. Make header_format test-only. For get_into, change the fuzz target to use `get` and delete it, or gate it with a cargo feature the fuzz crate enables, as cardea-tpm does with `mock`; cfg(fuzzing) would break the hook's cargo check.

## Tenets

Most of the tenets hold. I read every firmware/ module except firmware/build.rs, efi/devpath.rs, efi/mod.rs, crc32.rs and link.ld at a09c594, plus the handles, events, boot-manager and GPT library code. I did not run anything.

**What holds up**
- **Global re-entrancy:** I traced the notification callbacks. EVENTS, DB, IMAGES, VOLUMES, DEVICES, GPU and STATE are all released before image code runs, so I found no path where an image trips the `Global` assertion. One ordering bug sits next to this (finding 2).
- **Fallible allocation:** clippy.toml bans the common infallible APIs, and each non-test exemption I listed states a reason. `Iterator::collect` is not banned. The non-test uses my search turned up sit in boot-time or boot-manager code; I did not open the ones in crates/handles or crates/tpm.
- **SAFETY comments:** they are enforced by a lint, and no module opts out.
- **Panics from a disk:** I found none in the GPT parser. Its entry array is bounded and backed by a Kani proof.

**What does not hold**
- The Install/UninstallMultipleProtocolInterfaces pair is not all-or-nothing.
- One GOP entry point still follows `This` unchecked, although REVIEW.md lists that class as closed.
- `unsafe` and `static mut` live outside the places CLAUDE.md names.

**The four recorded exceptions**
- **Authenticated write:** true, and really pinned. `attribute_rules` asserts `Unsupported` through both the raw and the typed path.
- **Unhashable PCR banks:** true (tcg.rs:175-179). The only assertion on that bitmap, measured_boot.rs:619, covers the zero case, so "no test" is right.
- **Leaked framebuffer:** true (gpu.rs:640-650). The hostile harness attaches no GPU, so it cannot see a regression.
- **Variable read halting:** the text is wrong. The halt is also reachable after an image has run (finding 4).

Several deliberate differences are missing from the list (finding 5).

**Not covered.** **Not read line by line:** crates/fat, pe, varstore, tpm, gfx, mmu, memmap, fdt, devpath, virtqueue and acpi. I only searched them for panics, infallible allocation and exemptions. I also did not read the fuzz targets, or the whole sabotage sweep (only the entry names shown in truncated output, plus a search for entries on particular files).

**Not checked:** whether every sabotage entry still matches its target, the libkrun side of the contract, and torn writes in the variable store.

**From knowledge, not from sources:** statements about edk2 and the UEFI specification. Neither tree was in the review set.

**Needs a run:** findings 1 to 4 are traced from the code only. Each needs a new case in harness/hostile, and the GOP case also needs a virtio-gpu device added to run.sh.

### T1. Install/UninstallMultipleProtocolInterfaces are not all-or-nothing: a failed uninstall can destroy the handle, and low memory can report success for work not done

Reviewer: bug, medium. Verifier: **confirmed**, bug, medium.

**Evidence.** - firmware/src/efi/bs.rs:899-908: uninstall removes the pairs one by one. On a failure it reinstalls the earlier ones with `handles::install(&mut h, ...)` and ignores the result.
- crates/handles/src/db.rs:310-315: removing a handle's last protocol removes the handle, so that reinstall gets NoSuchHandle (db.rs:255-256).
- bs.rs:900-901: if recording a removed pair fails for lack of memory, that pair is already uninstalled but is not in `removed`, so it is never put back.
- bs.rs:913-928: `collect_pairs` does `break` when its push fails and returns the shorter list. bs.rs:818-855 then returns SUCCESS for whatever was collected, possibly nothing.
- bs.rs:835-850: if the push into `done` fails after an install, that interface stays installed while the caller gets OUT_OF_RESOURCES.
- Coverage: a search of harness/, fuzz/ and crates/ for `install_multiple` finds nothing, while the same search for MEMORY_ATTRIBUTES_TABLE_GUID finds harness/hostile/src/main.rs:886. The starved case (main.rs:570-602) uses only the single-protocol services.

**Scenario.** No memory pressure is needed. A handle carries only protocol A. An image calls UninstallMultipleProtocolInterfaces(h, A, a, B, b) where B is not installed. A is removed and the handle disappears. B then fails, the rollback cannot find the handle, and the caller gets INVALID_PARAMETER for a call that should have changed nothing. Separately, with the heap exhausted, InstallMultipleProtocolInterfaces(NULL handle, A, a) returns SUCCESS with a null handle and nothing installed.

**Recommendation.** - Move both operations into cardea-handles as one database call that checks every pair first and then applies them, so no rollback is needed.
- The argument array is already on the stack and holds at most 15 pairs, so use a fixed array and drop the heap from this path.
- Add host tests for the last-protocol case and the refusing-allocator case, a starved hostile case, and a sabotage entry.

**Verifier.** Traced at a09c594, and every step holds. firmware/src/efi/bs.rs:898-909 uninstalls pair by pair. crates/handles/src/db.rs:310-314 deletes the handle when its last protocol goes. The rollback then calls handles::install with that non-null handle, gets NoSuchHandle (db.rs:255) and discards it. So UninstallMultiple(h, A, a, B, b) with B absent destroys the handle and returns INVALID_PARAMETER. A pair whose record push fails is not in `removed`, so it is not restored either. collect_pairs (bs.rs:913-929) breaks on a failed push. With an exhausted heap, InstallMultiple then loops over nothing, writes back the null handle and returns SUCCESS. If the push into `done` fails after an install (bs.rs:836-841), that interface is left installed. No test covers this: a search of harness, fuzz and crates for install_multiple finds only bs.rs, and the starved handle case (harness/hostile/src/main.rs:570) uses only the single-interface services. No exception is recorded. The no-memory-pressure case needs a loader that passes a wrong pair, so in practice it is a buggy-image path.

### T2. The memory attributes table is published before it is recorded, so a notification that allocates runtime memory leaves the OS a freed table

Reviewer: bug, low. Verifier: **confirmed**, bug, low.

**Evidence.** - firmware/src/memattr.rs:267: `install_table` calls `tables::install_config_table`. That signals the table's event group and runs image notifications (firmware/src/efi/tables.rs:128, efi/events.rs:76-79).
- memattr.rs:273-275: only afterwards does it do `TABLE.replace((p, described))` and free whatever was there.
- An AllocatePages or FreePages inside the notification calls `refresh` (efi/bs.rs:74 and 83, memattr.rs:295-298), which enters `install_table` again while TABLE still names the old table.
- The one sabotage entry for `refresh`, and the hostile case it names, cover staleness, not this order (harness/sabotage/sweep.py:40-44).

**Scenario.** 1. After ReadyToBoot, an image has an event in the memory-attributes-table group whose function once allocates and frees a runtime page.
2. A runtime allocation makes the outer call publish table P1.
3. The notification's nested calls publish newer tables and record the last one in TABLE.
4. Back in the outer call, `replace` returns that last table and frees it, although it is the one the configuration table points at.
5. The runtime regions are as they were, so the recorded fingerprint matches and later `refresh` calls do not repair it.
6. The next pool allocation can overwrite the table the OS will parse.

**Recommendation.** Record the new table and take the old one out before publishing. Free only a table that the configuration table no longer names, checked after the signal. Better, give the table one owner that derives 'installed' from the configuration table itself. Add a hostile case with a notification that allocates, and a sabotage entry for the order.

**Verifier.** The order is as described. firmware/src/memattr.rs:267 publishes through tables::install, which signals the table's group and dispatches (firmware/src/efi/tables.rs:128, efi/events.rs:76-79). TABLE is replaced only at memattr.rs:273. No Global is held across the dispatch, so the notification can call AllocatePages and reach refresh (bs.rs:74, 83), which nests install_table while TABLE holds the older table. After the notification allocates and then frees a runtime page, TABLE and the configuration table both name the newest table P3. The outer replace((P1, d1)) then returns P3 and frees it. d1 equals the current fingerprint, so refresh does not repair it. The nested signal only queues the event again at its own TPL, so nothing stops the sequence. The hostile case (main.rs:868) registers no notification. It needs an image with an event in that group that allocates runtime memory, so low is right.

### T3. GOP SetMode writes through the caller's `This` without looking it up, the pattern REVIEW.md lists as closed

Reviewer: mismatch, medium. Verifier: **confirmed**, mismatch, medium.

**Evidence.** - firmware/src/virtio/gpu.rs:434-448: `this` is checked only for null, then cast with `&mut *(this as *mut Gop)`, and `update_mode_info` writes the mode and info fields after the protocol.
- REVIEW.md, first risky pattern: 'look the value up in a table of what we handed out'. Its tenets line names 'pointers followed without being looked up'.
- BlockIo, DiskIo, the simple file system and file handles all do the lookup (block.rs:133-135, fs.rs:237-250).
- Alignment is not checked either, although abi.rs:9-13 makes it part of the contract.
- Nothing tests it: harness/hostile/src/main.rs has no graphics_output use, and harness/hostile/run.sh attaches only a block device and a keyboard.

**Scenario.** An image copies the three-function GOP protocol structure, as the hostile loader does for BlockIo, and calls SetMode through the copy. The mode really changes, but the firmware writes the mode number, framebuffer fields and mode information past the end of the caller's copy. That corrupts the image's memory, and the installed `Mode` keeps describing the old resolution.

**Recommendation.** Keep the `Gop` pointer made in `add` beside the `Gpu`, refuse any other `this` with INVALID_PARAMETER, and update the firmware's own structure. Add a virtio-gpu device to harness/hostile/run.sh with a forged-GOP case, plus a sabotage entry. Check FreePool in the same pass: mem.rs:165-172 reads the header with an aligned read from an address it only checks for null and a minimum.

**Verifier.** firmware/src/virtio/gpu.rs:434-449 checks `this` only for null, casts it to the private `Gop`, and update_mode_info writes `mode` and `info`, which lie after the public protocol. CLAUDE.md trusts a caller's pointer only as pointing at an object of its declared type. A copied gop::Protocol satisfies that but is not a `Gop`, so the write goes past it and the installed Mode stays stale. REVIEW.md's first risky pattern asks for a lookup, and block.rs:133 and fs.rs:237-250 do one. The hostile suite has forged-This cases for BlockIo and the simple file system (main.rs:300, 325) but none for GOP, and run.sh attaches no GPU. Severity is at the low end of medium, because loaders normally pass the installed pointer. The FreePool note is also accurate: mem.rs:165-172 does an aligned read from an address that is not checked for alignment.

### T4. The boot manager halts the machine when a returned image leaves no memory, and REVIEW.md records only 'before any image runs'

Reviewer: mismatch, medium. Verifier: **partly**, mismatch, low.

**Evidence.** - REVIEW.md:58-59 limits the exception to 'A variable read before any image runs'.
- crates/bootmgr/src/lib.rs:270-291 reads variables and builds paths again for each option, after earlier images have returned. Its exemption at :15-20 says 'between images'. firmware/src/bds.rs:7-11 says the same.
- firmware/src/vars.rs:169-179 uses the infallible `to_vec`.
- firmware/src/efi/image.rs:536-558 frees an image's own pages when it ends, but not what it got from AllocatePages or AllocatePool. That memory stays taken.
- The commit behind the exception (e2ab535) itself says 'before or between images'.
- REVIEW.md:40-42 calls for 'fallible allocation on every path an image can reach'.

**Scenario.** The first BootOrder entry is a buggy or hostile loader that allocates until it fails and then returns an error. The firmware unloads it and reads the next Boot#### variable. The allocation fails and the panic handler halts. The next option, the default loader and the 'no bootable device' prompt are never reached, and the only sign is a line on the serial port.

**Recommendation.** At minimum, correct the exception to cover the whole boot manager, and add a test. The better fix is to separate the two reasons:
- Keep the halt for the measurement reads, where a wrong value would be measured.
- Make the boot manager's own reads and path building return an out-of-memory error, so a failed pass is reported on the display.
- Consider resetting the machine there, since the leaked memory cannot be recovered.

**Verifier.** The documentation mismatch is real. REVIEW.md:58 says 'before any image runs', while commit e2ab535 says 'before or between images'. crates/bootmgr/src/lib.rs:270-291 reads again after images return, and vars.rs:178 and the bootmgr collections allocate infallibly. The described scenario is overstated. When an application returns, or any image returns an error, start_image calls unload and the image's own pages go back to the map (firmware/src/efi/image.rs:425-437 and the end of `unload`), so memory exists again for the small reads. A loader that drains AllocatePages or LOADER_DATA also leaves the BOOT_SERVICES_DATA free lists that the firmware heap uses (mem.rs pools are per type). The large allocations for the next image are fallible and only skip that option. A halt needs an image that also drains BOOT_SERVICES_DATA and either gives back too few pages (very small) or stays resident (a boot-services driver returning SUCCESS). That is reachable by a hostile image, not by an ordinary leaking loader. A run would settle it: BootOrder with a driver-subsystem image that exhausts BOOT_SERVICES_DATA and returns SUCCESS, followed by a good option.

**Verifier's recommendation.** Correct the REVIEW.md exception to 'before or between images', naming the boot manager as well as the variable read. Making the boot manager's own reads and path building fallible is an optional design change. Resetting the machine there is not justified by the evidence.

### T5. Deliberate differences from the specification and edk2 are missing from the exceptions list

Reviewer: mismatch, medium. Verifier: **partly**, mismatch, low.

**Evidence.** REVIEW.md says a difference from the specification or edk2 that is not listed is a mismatch. These are decided in code and not listed:
- SetVirtualAddressMap and ConvertPointer return UNSUPPORTED (firmware/src/runtime.rs:5-9 and 261-272). limina's docs/design/firmware-and-acpi.md:139 still lists them as part of the surface the stock floor needs.
- SetWatchdogTimer returns SUCCESS and arms nothing (firmware/src/efi/bs.rs:565-574).
- RegisterKeyNotify accepts a registration and never calls it (firmware/src/console.rs:719-721).
- LoadImage by path reads only volumes the firmware mounted itself. An unknown handle is NoFileSystem (firmware/src/efi/image.rs:163-173, fs.rs:734-740). A search for LoadFile or load_file finds nothing, while the same search finds the watchdog code.
- ConnectController and DisconnectController only check the handle (bs.rs:576-601).
- An unreadable variable store is left alone and the boot runs on RAM (firmware/src/vars.rs:43-61).

**Scenario.** A loader arms the watchdog before starting a kernel and relies on a reset if it hangs. It is told SUCCESS and the VM hangs for good. Or an image installs its own file system and calls LoadImage with a path on it, and gets NOT_FOUND. Whoever investigates, or the next reviewer, cannot tell from REVIEW.md whether either was intended.

**Recommendation.** Add each to REVIEW.md with its reason and the test that pins it. Hostile cases are cheap for the first four. For the watchdog, reconsider the status: UNSUPPORTED is the specification's answer for a system without a watchdog timer, if the loaders tolerate it. Correct the design document's list of runtime services.

**Verifier.** The code behaves as cited and REVIEW.md's exceptions list has none of these. The watchdog returns SUCCESS and arms nothing (bs.rs:565-574). RegisterKeyNotify never calls back (console.rs:719-721). Connect and DisconnectController only check the handle (bs.rs:576-601). LoadImage by path reads only VOLUMES (fs.rs:734-740), and NoFileSystem maps to NOT_FOUND (fs.rs:158). No LoadFile support exists. Two items are weaker. SetVirtualAddressMap and ConvertPointer returning UNSUPPORTED is announced in the RT properties table (runtime.rs:556-566), which the specification provides for, so it differs only from edk2 and from the design document's list. Leaving an unreadable variable store alone is already recorded in REVIEW.md under 'A refusal that destroys' (ed9c34f). Most of the others carry their reason in a code comment, so the gap is in the record rather than in behaviour, which makes it low. The watchdog status is the one with a user-visible consequence.

**Verifier's recommendation.** List the watchdog, RegisterKeyNotify, ConnectController/DisconnectController, LoadImage limited to the firmware's own volumes, and the missing virtual address map (difference from edk2, announced in the RT properties table). The variable-store item needs at most a pointer to the existing pattern. Correct the runtime-services list in firmware-and-acpi.md. Change the watchdog status only after checking that shim, GRUB and systemd-boot tolerate UNSUPPORTED.

### T6. The heap keeps serving after ExitBootServices, and 'runtime code never allocates' is only a comment

Reviewer: design-change, low. Verifier: **confirmed**, design-change, low.

**Evidence.** - The rule is stated in firmware/src/runtime.rs:8-10, vars.rs:11-12 and mem.rs:416.
- mem.rs:422-443: the global allocator does not look at the phase. `exit_boot_services` (efi/bs.rs:511-535) only sets a flag in RUNTIME.
- clippy.toml bans infallible calls, so a fallible `try_vec` on a runtime path passes the lint.
- CLAUDE.md:66-67 says 'the phase is a type: boot services are not reachable after ExitBootServices'. In the code the phase is an enum that callers query (runtime.rs:54-88).
- A search for heap and phase checks in firmware/ and harness/ finds no test or sabotage entry for this invariant.

**Scenario.** I found no runtime path that allocates today. If a later change to SetVariable adds a fallible temporary buffer, it compiles, passes clippy and passes every boot-time test. Called from Linux, the allocator hands out boot-services memory the kernel has already reused, and the firmware silently overwrites kernel data.

**Recommendation.** Close the allocator at ExitBootServices, for example by marking `Memory` as handed over so that every allocation or free after it panics with a clear message. The mistake then becomes loud at the first runtime call. Add a sabotage entry. Change the CLAUDE.md sentence to say what the code does, unless the phase really becomes a type.

**Verifier.** The allocator at firmware/src/mem.rs:416-443 never consults the phase, and exit_boot_services (bs.rs:511-535) only clears table fields, tells the variable store and sets the phase. The rule is stated only in comments (runtime.rs:8-10, vars.rs:11-12, mem.rs:416). clippy.toml bans infallible calls only, so try_vec on a runtime path would pass. The sabotage list has no entry for this. CLAUDE.md's 'the phase is a type' does not match the queried enum at runtime.rs:57-88. A search of runtime.rs and crates/varstore found no allocation on a runtime service path (only load_option.rs, used at boot), so this is hardening and not a live bug.

**Verifier's recommendation.** Close the heap at ExitBootServices, but weigh the failure mode. The panic handler halts (main.rs:317-327), which would hang the guest CPU inside a runtime call. Refusing the allocation with null, plus a serial line, protects kernel memory and lets fallible code answer OUT_OF_RESOURCES. Make it a panic only if the owner prefers the loud stop. Also correct the CLAUDE.md sentence.

### T7. `unsafe` and `static mut` live outside the places CLAUDE.md allows, and the lint does not hold the list

Reviewer: mismatch, low. Verifier: **partly**, mismatch, low.

**Evidence.** - CLAUDE.md names the allowed modules and calls an `unsafe` block elsewhere 'a design failure'. These are neither on the list nor protocol entry points: firmware/src/acpi.rs:26, 33 and 50; machine.rs:78-109; main.rs:78, 125, 261 and 291; peload.rs:84; bds.rs:55; and the ring in virtio/mod.rs:186-243, which calls itself 'one of the firmware's unsafe homes' (:8).
- CLAUDE.md:91 says 'No `static mut`', but firmware/src/tcg.rs:283 has `static mut PROTOCOL` and arch.rs:153-155 has the translation tables.
- Four modules contain no `unsafe` and do not forbid it: gfxcon.rs, logo.rs, partitions.rs and vars.rs. Seven others do carry the forbid.
- CLAUDE.md:51-53 describes modules carrying an `expect(undocumented_unsafe_blocks)`. A search finds none; the only hit for that lint is firmware/Cargo.toml:45.

**Scenario.** A new raw-slice block in logo.rs or partitions.rs builds cleanly as long as it has a SAFETY comment, although those modules have no business with it. A reviewer who checks the code against CLAUDE.md finds six modules in breach and cannot tell which are accepted.

**Recommendation.** - Make the TCG2 protocol a `Global`, like the memory attribute protocol (memattr.rs:177).
- Build the VMM-window slices in mem.rs, next to `Window` and `copy_low_window`, so acpi.rs needs no `unsafe`.
- Add virtio/mod.rs, machine.rs, main.rs and peload.rs to the named list if they are to stay, and list the MMU tables as the one `static mut` exception.
- Put `#![forbid(unsafe_code)]` in the four clean modules, and remove the sentence about waiting modules.

**Verifier.** The core holds. machine.rs:78-109, peload.rs:84, main.rs:125 and virtio/mod.rs:186-243 hold `unsafe` and are not on CLAUDE.md's list, although virtio/mod.rs:8 calls itself one of the unsafe homes. tcg.rs:283 has `static mut PROTOCOL` and arch.rs:153-155 the page tables, against 'No static mut'. gfxcon, logo, partitions and vars contain no unsafe and do not forbid it, while seven other modules do. No module carries expect(undocumented_unsafe_blocks). Some of the list is overstated. The named list includes 'the tables handed to the OS', which arguably covers acpi.rs and the SMBIOS reads at main.rs:261 and 291. main.rs:78 is a safe function with no unsafe block. The CLAUDE.md sentence about waiting modules is conditional, so it is vacuous rather than false.

**Verifier's recommendation.** As proposed for the TCG2 Global, the four forbids and naming virtio/mod.rs, machine.rs, peload.rs and main.rs. For acpi.rs, either say that 'tables handed to the OS' covers it or move the slice building to mem.rs. List the MMU tables as the static mut exception.

### T8. A crate-wide dead_code allowance hides unused functions, and several documents no longer match the code

Reviewer: cleanup, low. Verifier: **confirmed**, cleanup, low.

**Evidence.** - firmware/src/main.rs:8-9: `allow(dead_code)` with the comment 'Bring-up: the UEFI core lands ahead of the drivers', which is history.
- It hides `describe_address` (efi/image.rs:147-148, 'for exception reports', which exception.rs never calls), `log_bytes` (tcg.rs:485-486), `config_table` (efi/tables.rs:132) and `events::exists` (efi/events.rs:51). A search for these names finds only their definitions.
- README.md:12-27 omits seven crates present in Cargo.toml: acpi, bounds, fallible, fdt, memmap, time and virtqueue.
- README's machine contract omits two inputs read in machine.rs:161-172: `libkrun,extra-bootargs` and `libkrun,boot-menu`.
- CLAUDE.md:130 names LIMINA_GOP_FIRMWARE. limina's docs, crates and scripts contain no such variable, while LIMINA_FIRMWARE is found in many files.
- limina's docs/design/firmware-and-acpi.md:159 describes converting edk2 variable stores, and :187-188 says there is no migration.
- firmware/src/virtio/rng.rs:61: 'is written as before' tells history.

**Scenario.** An image crashes under the firmware. The exception report prints a bare address, although the function that would name the image exists, because nothing calls it and no warning says so. A VMM author who follows README's machine contract does not learn that the firmware reads extra kernel arguments and a boot-menu request.

**Recommendation.** Remove the `allow(dead_code)`. Call `describe_address` from the exception handler, reading the image list without the `Global` assertion since the exception may arrive while it is held, and delete the rest of the unused code. Bring README's crate table and machine contract up to date, drop LIMINA_GOP_FIRMWARE, and remove the migration paragraph from the design document.

**Verifier.** All items check out. main.rs:8-9 has the crate-wide allow with the bring-up comment. describe_address (image.rs:148), log_bytes (tcg.rs:486), config_table (tables.rs:132) and events::exists (events.rs:51) appear only at their definitions, and exception.rs prints raw addresses only. README's crate table omits acpi, bounds, fallible, fdt, memmap, time and virtqueue, all in Cargo.toml:4-21. README does not mention libkrun,extra-bootargs or libkrun,boot-menu, both read at machine.rs:161-172. CLAUDE.md names LIMINA_GOP_FIRMWARE, which a search of limina's docs, crates, scripts, xtask and CLAUDE.md does not find, while LIMINA_FIRMWARE is found in 13 of those files. firmware-and-acpi.md describes a variable-store migration in one section and says 'No variable-store migration' in phase 3. The comment at rng.rs:61 says 'as before'.
