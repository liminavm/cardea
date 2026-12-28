#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Break Cardea on purpose, and report which breakages the checkers notice.

A passing test or proof says nothing about what it would catch. Each entry below is a small edit
that makes Cardea wrong in a way a hostile disk, image, store or caller could exploit or observe,
applied alone to a clean file, checked by its witness, and reverted. `RED` is the witness
catching it; `SURVIVED` is a hole.

    harness/sabotage/sweep.py [pattern ...]

Entries match by substring of their name; with none, every entry runs. Every edit is an exact
string replacement that must match once, and all targets are checked before anything builds, so
a refactor that moves a target fails loudly instead of quietly testing nothing.

A witness is `<package>:<cargo test filter>`, `kani:<package>:<harness>` for one Kani proof,
named as `cargo kani list` names it (`module::proofs::name`), `oom:<harness>:<cargo test filter>`
for a harness of its own workspace that refuses allocations (`harness/<harness>-oom`),
`lint:<package>` for a property the compiler or clippy holds, or `hostile:<case>` for one case of
the hostile loader (`harness/hostile`), run on a firmware built with the sabotage; a case the
run never reaches, because the firmware died first, is caught too. A witness that runs past
`WITNESS_TIMEOUT` is killed with everything it started and reported as `TIMEOUT`. A witness that
runs nothing, a filter that matches no test or a harness name Kani does not know, is
`NO-WITNESS`, never `RED`: both exit non-zero without checking anything.
"""

import os
import re
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Seconds; the slowest witness (a Kani proof) takes a few minutes.
WITNESS_TIMEOUT = 1800

# (name, file, what to replace, what with, witness)
SABOTAGES = [
    (
        'the store may be compacted in place, over itself',
        'crates/varstore/src/lib.rs',
        '            if self.spare.is_some() {\n                return self.compact(Some(',
        '            if false {\n                return self.compact(Some(',
        'cardea-varstore:a_write_that_needs_room_is_all_or_nothing',
    ),
    (
        'a compacted copy may replace the store unsealed',
        'crates/varstore/src/lib.rs',
        '        self.poke_spare(COPY_STATE, &[SEALED]);\n',
        '',
        'cardea-varstore:a_reclaim_loses_nothing',
    ),
    (
        'a compacted copy may be put in place without its checksum',
        'crates/varstore/src/lib.rs',
        '        if crc32(&half[FIRST_RECORD..end]) != sum {\n',
        '        if false && sum != 0 {\n',
        'cardea-varstore:a_broken_seal_is_not_followed',
    ),
    (
        "a variable's data may pass for a sealed copy",
        'crates/varstore/src/lib.rs',
        '        self.erase(half, half + FIRST_RECORD);\n',
        '',
        'cardea-varstore:data_an_earlier_firmware_stored_is_no_sealed_copy',
    ),
    (
        'a sealed copy may end past the store',
        'crates/varstore/src/lib.rs',
        '    ((FIRST_RECORD..=size.min(half.len())).contains(&end)',
        '    ((FIRST_RECORD..=half.len()).contains(&end)',
        'kani:cardea-varstore:proofs::a_sealed_copy_lies_inside_the_store',
    ),
    (
        'a caller may write what the firmware says about Secure Boot',
        'crates/varstore/src/stores.rs',
        '        policy::check(name, guid, attributes, data.len())?;\n',
        '',
        'hostile:the_secure_boot_state_is_the_firmwares',
    ),
    (
        'a key variable may be written without its signature',
        'crates/varstore/src/policy.rs',
        '    if !delete && KEYS',
        '    if false && !delete && KEYS',
        'cardea-varstore:a_key_variable_without_its_signature_is_refused',
    ),
    (
        'a record from an earlier boot may speak for the firmware',
        'crates/varstore/src/stores.rs',
        '            nv.remove(&units[..n], &EFI_GLOBAL_VARIABLE);\n',
        '            let _ = n;\n',
        'cardea-varstore:a_stored_record_does_not_speak_for_the_firmware',
    ),
    (
        'a driver may take a device nobody resets for the OS',
        'firmware/src/virtio/mod.rs',
        '                    || t.devices.try_push(*self).is_ok())\n',
        '                    || self.base != 0)\n',
        'hostile:every_device_is_reset_for_the_os',
    ),
    (
        'a request may reach a device that is the OS\'s',
        'firmware/src/virtio/mod.rs',
        '        if TAKEN.with(|t| t.handed_over) {\n',
        '        if false {\n',
        'hostile:a_read_after_exit_boot_services_fails_at_once',
    ),
    (
        'memory may be handed out after ExitBootServices',
        'firmware/src/efi/bs.rs',
        '    mem::hand_over();\n',
        '',
        'hostile:no_memory_is_handed_out_after_exit_boot_services',
    ),
    (
        'the memory attributes table may go stale after ReadyToBoot',
        'firmware/src/memattr.rs',
        '    if TABLE.with(|t| t.is_some_and(|(_, d)| d != runtime_regions())) {\n',
        '    if false {\n',
        'hostile:the_memory_attributes_table_describes_runtime_memory',
    ),
    (
        'a runtime service may return with the caller\'s x18 changed',
        'firmware/src/runtime.rs',
        '                    "ldp x18, x30, [sp], #16",\n',
        '                    "ldp xzr, x30, [sp], #16",\n',
        'hostile:runtime_services_keep_x18',
    ),
    (
        'the memory attributes table may leave runtime code writable',
        'firmware/src/memattr.rs',
        'efi::RUNTIME_SERVICES_CODE => Some(efi::MEMORY_RUNTIME | efi::MEMORY_RO),',
        'efi::RUNTIME_SERVICES_CODE => Some(efi::MEMORY_RUNTIME),',
        'hostile:the_memory_attributes_table_describes_runtime_memory',
    ),
    (
        'a memory attribute change may leave the entries as they were',
        'crates/mmu/src/lib.rs',
        '                t.table(leaf.table)[leaf.index] = new;\n',
        '                let _ = new;\n',
        'hostile:memory_attributes_read_back_what_was_set',
    ),
    (
        'freed pages may keep their memory attributes',
        'firmware/src/mem.rs',
        '    if !crate::memattr::clear_all(f.start(), f.bytes()) {\n',
        '    if false {\n',
        'hostile:memory_attributes_read_back_what_was_set',
    ),
    (
        'FreePool may read a header at a misaligned address',
        'firmware/src/mem.rs',
        '        if (p as usize) < HEADER || !(p as usize).is_multiple_of(HEADER) {\n',
        '        if (p as usize) < HEADER {\n',
        'hostile:free_pool_refuses_a_misaligned_pointer',
    ),
    (
        'a pool block may go back to the map without the end of its free',
        'firmware/src/mem.rs',
        '        Some(f) => give_back(f),\n        None => Ok(()),\n',
        '        Some(_) | None => Ok(()),\n',
        'hostile:a_freed_pool_block_loses_its_attributes',
    ),
    (
        'a free of runtime memory may name only the pages asked for',
        'crates/memmap/src/lib.rs',
        '            pages.to_granules().ok_or(Error::InvalidParameter)?\n',
        '            pages\n',
        'cardea-memmap:a_free_names_the_whole_extent_it_frees',
    ),
    (
        'pages may be handed out before their attributes are cleared',
        'crates/memmap/src/lib.rs',
        'r.kind, BOOT_SERVICES_DATA, Origin::Leaving)?;',
        'r.kind, CONVENTIONAL_MEMORY, Origin::Free)?;',
        'cardea-memmap:pages_being_freed_are_handed_to_nobody',
    ),
    (
        'a retype may make conventional memory',
        'crates/memmap/src/lib.rs',
        '        if to == CONVENTIONAL_MEMORY || matches!(origin, Origin::Free | Origin::Leaving) {\n            return',
        '        if false {\n            return',
        'cardea-memmap:pages_being_freed_are_handed_to_nobody',
    ),
    (
        'a table may be freed while the OS is still pointed at it',
        'crates/memmap/src/published.rs',
        '    let old = p.record(Some(new));\n    if !p.publish()\n',
        '    let mut old = p.record(Some(new));\n    if let Some(t) = old.take() {\n        p.free(t);\n    }\n    if !p.publish()\n',
        'cardea-memmap:a_table_replaced_while_it_is_announced_leaves_the_newest_one',
    ),
    (
        'a table that could not be named may stay on record',
        'crates/memmap/src/published.rs',
        '        && let Some(unnamed) = p.record(None)\n',
        '        && let Some(unnamed) = None\n',
        'cardea-memmap:a_table_that_cannot_be_named_is_freed',
    ),
    (
        'a split block may lose its access flag',
        'crates/mmu/src/lib.rs',
        '            *e = (base + ((i as u64) << shift(child))) | attrs | kind;\n',
        '            *e = (base + ((i as u64) << shift(child))) | (attrs & !AF) | kind;\n',
        'cardea-mmu:changes_agree_with_a_page_by_page_model',
    ),
    (
        'execute-never may set the EL1 bit at EL2',
        'crates/mmu/src/lib.rs',
        '            Regime::El2 => UXN,\n',
        '            Regime::El2 => PXN | UXN,\n',
        'cardea-mmu:execute_never_is_two_bits_at_el1_and_one_at_el2',
    ),
    (
        'a change may split blocks before it has every table it needs',
        'crates/mmu/src/lib.rs',
        '                None => {\n                    for &pa in &pages[..i] {\n                        t.free(pa);\n                    }\n                    return Err(Error::OutOfMemory);\n                }\n',
        '                None => break,\n',
        'cardea-mmu:without_memory_for_its_tables_a_change_changes_nothing',
    ),
    (
        'a cache slot may allocate infallibly',
        'crates/fat/src/cache.rs',
        '        let data = try_vec(0u8, self.page_size).ok()?;\n',
        '        let data = alloc::vec![0u8; self.page_size];\n',
        'cardea-fat:a_slot_that_cannot_be_allocated_is_out_of_memory',
    ),
    (
        'OutputString may copy its string to the heap',
        'firmware/src/console.rs',
        '        piece[..n].copy_from_slice(part);\n',
        '        let heap = alloc::vec::Vec::from(part);\n        piece[..n].copy_from_slice(&heap);\n',
        'hostile:starved_output_string_survives',
    ),
    (
        'a file\'s long name may be read infallibly',
        'crates/fat/src/fs.rs',
        '                        long = Some(try_to_vec(&all[..len])?);',
        '                        long = Some(all[..len].to_vec());',
        'hostile:starved_file_services_survive',
    ),
    (
        'the handle list may collect infallibly',
        'crates/handles/src/db.rs',
        '        try_collect(self.handles.keys()).map_err(|_| Error::OutOfResources)',
        '        Ok(self.handles.keys().collect())',
        'hostile:starved_handle_services_survive',
    ),
    (
        'closing an event may collect its registrations infallibly',
        'crates/handles/src/lib.rs',
        '        let mut at = 0;\n        while let Some(&k) = self.order.get(at) {\n',
        '        let _: Vec<K> = self.keys().collect();\n'
        '        let mut at = 0;\n        while let Some(&k) = self.order.get(at) {\n',
        'oom:handles:an_event_with_registrations_closes_without_memory',
    ),
    (
        'an infallible collect may pass the lint',
        'crates/handles/src/db.rs',
        '        try_collect(self.handles.keys()).map_err(|_| Error::OutOfResources)',
        '        Ok(self.handles.keys().collect())',
        'lint:cardea-handles',
    ),
    (
        'LoadImage may copy its path infallibly',
        'firmware/src/efi/image.rs',
        '    let Ok(full) = try_to_vec(unsafe { abi::device_path(path) }) else {\n'
        '        return Status::OUT_OF_RESOURCES;\n    };\n',
        '    let full = unsafe { abi::device_path(path) }.to_vec();\n',
        'hostile:starved_load_image_survives',
    ),
    (
        'a block read may run past its device',
        'crates/blockdev/src/lib.rs',
        '        range::blocks(lba, buf.len() as u64, m.block_size, m.last_block)?;\n'
        '        let (disk, lba) = self.resolve(k, lba)?;\n',
        '        let (disk, lba) = self.resolve(k, lba)?;\n',
        'hostile:a_scribbled_last_block_does_not_extend_the_device',
    ),
    (
        'a block write to read-only media may reach the device',
        'crates/blockdev/src/lib.rs',
        '        range::blocks(lba, buf.len() as u64, m.block_size, m.last_block)?;\n'
        '        if m.read_only {\n            return Err(Error::WriteProtected);\n        }\n',
        '        range::blocks(lba, buf.len() as u64, m.block_size, m.last_block)?;\n',
        'hostile:a_scribbled_read_only_flag_does_not_unprotect',
    ),
    (
        'a byte read may ignore its offset within the block',
        'crates/blockdev/src/lib.rs',
        '        while pos < end {\n'
        '            let (lba, within) = (pos / bs, (pos % bs) as usize);\n'
        '            if within == 0 && end - pos >= bs {\n'
        '                let whole = ((end - pos) / bs * bs) as usize;\n'
        '                self.read(',
        '        while pos < end {\n'
        '            let (lba, within) = (pos / bs, 0usize);\n'
        '            if within == 0 && end - pos >= bs {\n'
        '                let whole = ((end - pos) / bs * bs) as usize;\n'
        '                self.read(',
        'hostile:a_scribbled_block_size_changes_nothing',
    ),
    (
        'an unknown BlockIo This may name a device',
        'firmware/src/block.rs',
        '    DEVICES.with(|d| d.by_interface(this.addr()))\n',
        '    DEVICES.with(|d| d.by_interface(this.addr()).or_else(|| d.keys().next()))\n',
        'hostile:a_forged_block_io_is_refused',
    ),
    (
        'an unknown simple file system This may name a volume',
        'firmware/src/fs.rs',
        '.find(|&&(a, _)| a == this.addr())',
        '.find(|_| !this.is_null())',
        'hostile:a_forged_file_system_is_refused',
    ),
    (
        'SetMode may write through a This nobody installed',
        'firmware/src/virtio/gpu.rs',
        '        if this.cast::<Gop>() != g.interface {\n            return Err(Error::Invalid);\n        }\n',
        '        g.interface = this.cast::<Gop>();\n',
        'hostile:a_forged_graphics_output_is_refused',
    ),
    (
        'a partition may reach past its parent',
        'crates/blockdev/src/lib.rs',
        '            .filter(|&l| l <= p.last_block)\n',
        '',
        'cardea-blockdev:a_partition_must_lie_inside_its_parent',
    ),
    (
        'a partition may read from the start of its disk',
        'crates/blockdev/src/lib.rs',
        '                    lba = start.checked_add(lba).ok_or(Error::OutOfRange)?;\n',
        '                    let _ = start;\n',
        'cardea-blockdev:a_partition_reads_its_blocks_of_the_disk',
    ),
    (
        'a block write may ignore write protection',
        'crates/blockdev/src/lib.rs',
        '        range::blocks(lba, buf.len() as u64, m.block_size, m.last_block)?;\n'
        '        if m.read_only {\n            return Err(Error::WriteProtected);\n        }\n',
        '        range::blocks(lba, buf.len() as u64, m.block_size, m.last_block)?;\n',
        'cardea-blockdev:a_write_is_refused_for_its_range_before_its_protection',
    ),
    (
        'any address may name a device',
        'crates/blockdev/src/lib.rs',
        '            .find(|(a, _)| *a == addr)',
        '            .find(|_| addr != 0)',
        'cardea-blockdev:only_registered_interfaces_name_a_device',
    ),
    (
        'a partial-block write may clobber the rest of its block',
        'crates/blockdev/src/lib.rs',
        '                self.read(k, lba, &mut bounce)?;\n'
        '                let n = (bs as usize - within).min((end - pos) as usize);\n'
        '                bounce[within..within + n].copy_from_slice(&buf[done..done + n]);',
        '                bounce.fill(0);\n'
        '                let n = (bs as usize - within).min((end - pos) as usize);\n'
        '                bounce[within..within + n].copy_from_slice(&buf[done..done + n]);',
        'cardea-blockdev:byte_access_matches_the_bytes_at_any_offset',
    ),
    (
        'a closed file handle may still be used',
        'firmware/src/fs.rs',
        '    if !OPEN.with(|o| o.contains(&p.addr())) {\n        return None;\n    }\n',
        '    if p.is_null() {\n        return None;\n    }\n',
        'hostile:a_closed_file_reaches_nothing',
    ),
    (
        'RegisterKeyNotify may take a null key',
        'firmware/src/console.rs',
        '(unsafe { abi::Out::new(handle) }, data.is_null(), f)',
        '(unsafe { abi::Out::new(handle) }, false, f)',
        'hostile:register_key_notify_needs_a_key_and_a_function',
    ),
    (
        'RegisterKeyNotify may take a null function',
        'firmware/src/console.rs',
        'let (Some(mut handle), false, Some(_)) =',
        'let (Some(mut handle), false, _) =',
        'hostile:register_key_notify_needs_a_key_and_a_function',
    ),
    (
        'UnregisterKeyNotify may remove what it never handed out',
        'firmware/src/console.rs',
        '        None => Status::INVALID_PARAMETER,\n    }\n}',
        '        None => Status::SUCCESS,\n    }\n}',
        'hostile:register_key_notify_needs_a_key_and_a_function',
    ),
    (
        'the console may read its mode back from the image',
        'firmware/src/console.rs',
        '            let mut v = s.view;\n',
        '            let mut v = s.view;\n            OUT.with(|o| v.mode = o.mode.mode as usize);\n',
        'hostile:a_scribbled_console_mode_is_survived',
    ),
    (
        'an empty WriteDisk may be refused for write protection',
        'firmware/src/block.rs',
        '    // write protection.\n    if size == 0 {\n        return Status::SUCCESS;\n    }',
        '    // write protection.\n    if size == 0 && !d.media.read_only {\n        return Status::SUCCESS;\n    }',
        'hostile:an_empty_disk_write_succeeds_on_read_only_media',
    ),
    (
        'a ReadDisk past the end may fail as a device error',
        'crates/blockdev/src/lib.rs',
        '    pub fn read_bytes(&mut self, k: Key, offset: u64, buf: &mut [u8]) -> Result<(), Error> {\n'
        '        let m = *self.media(k);\n'
        '        range::bytes(offset, buf.len() as u64, m.block_size, m.last_block)?;\n',
        '    pub fn read_bytes(&mut self, k: Key, offset: u64, buf: &mut [u8]) -> Result<(), Error> {\n'
        '        let m = *self.media(k);\n'
        '        range::bytes(offset, buf.len() as u64, m.block_size, m.last_block)\n'
        '            .map_err(|_| Error::Device)?;\n',
        'hostile:an_empty_disk_write_succeeds_on_read_only_media',
    ),
    (
        'a volatile variable may be rewritten as non-volatile',
        'crates/varstore/src/stores.rs',
        '            if in_volatile {\n                Err(Status::InvalidParameter)',
        '            if false {\n                Err(Status::InvalidParameter)',
        'cardea-varstore:a_variable_does_not_change_store',
    ),
    (
        'a non-volatile variable may be rewritten as volatile',
        'crates/varstore/src/stores.rs',
        '        } else if in_nv {\n            Err(Status::InvalidParameter)',
        '        } else if false {\n            Err(Status::InvalidParameter)',
        'cardea-varstore:a_variable_does_not_change_store',
    ),
    (
        'enumeration may stop at the end of the volatile store',
        'crates/varstore/src/stores.rs',
        '                Err(Status::NotFound) => self.nv.next_variable_name(&[], guid, phase),\n',
        '',
        'cardea-varstore:enumeration_walks_the_volatile_store_then_the_non_volatile_one',
    ),
    (
        'the volatile store may stay writable after ExitBootServices',
        'crates/varstore/src/stores.rs',
        '        self.volatile.set_read_only(true);',
        '',
        'cardea-varstore:after_exit_boot_services_only_the_non_volatile_store_changes',
    ),
    (
        'a freed handle slot may be reused under the same generation',
        'crates/handles/src/lib.rs',
        '            s.generation += 1;\n',
        '',
        'cardea-handles:a_stale_handle_never_names_its_slots_next_value',
    ),
    (
        'handles may be reported out of creation order',
        'crates/handles/src/lib.rs',
        '        let _ = self.order.try_push(key);',
        '        let _ = self.order.try_insert(0, key);',
        'cardea-handles:handles_are_reported_in_creation_order_even_when_slots_are_reused',
    ),
    (
        'a key may decode as another kind',
        'crates/handles/src/lib.rs',
        '    if v & ((1 << TAG_BITS) - 1) != tag {\n        return None;\n    }\n',
        '',
        'cardea-handles:a_key_is_a_non_null_aligned_pointer_of_its_own_kind',
    ),
    (
        'a protocol held BY_DRIVER may be uninstalled',
        'crates/handles/src/db.rs',
        '            if i.held() {\n                return Err(Error::InUse);\n            }\n',
        '',
        'cardea-handles:a_protocol_held_by_driver_is_not_removed_until_its_agent_is_gone',
    ),
    (
        'a refused uninstall of several protocols may remove the first',
        'crates/handles/src/db.rs',
        '        for (n, (guid, ptr)) in pairs.iter().enumerate() {\n            let i = ps\n',
        '        for (n, (guid, ptr)) in pairs.iter().enumerate().take(1) {\n            let i = ps\n',
        'cardea-handles:a_refused_uninstall_of_several_protocols_keeps_the_handle',
    ),
    (
        'one install may put a protocol on a handle twice',
        'crates/handles/src/db.rs',
        ' || pairs[..n].iter().any(|p| p.0 == *guid) {',
        ' {',
        'cardea-handles:several_protocols_install_together_or_not_at_all',
    ),
    (
        'an install without memory may leave its new handle behind',
        'crates/handles/src/db.rs',
        '                if handle.is_none() {\n                    self.handles.remove(h);\n                }\n',
        '',
        'oom:handles:several_protocols_install_together_or_not_at_all_without_memory',
    ),
    (
        'a registration without memory may miss an install',
        'crates/handles/src/db.rs',
        '            .for_each_mut(|_, n| short |= n.pending.try_reserve(hits(n)).is_err());\n',
        '            .for_each_mut(|_, n| short &= n.pending.try_reserve(hits(n)).is_err());\n',
        'oom:handles:several_protocols_install_together_or_not_at_all_without_memory',
    ),
    (
        'a pair list without its terminator may be cut short',
        'crates/handles/src/db.rs',
        '        Err(Error::OutOfResources)\n    }\n\n    pub fn as_slice',
        '        pairs.len = MAX_PAIRS;\n        Ok(pairs)\n    }\n\n    pub fn as_slice',
        'cardea-handles:a_pair_list_without_room_for_its_terminator_is_refused',
    ),
    (
        'an exclusive open may share a protocol',
        'crates/handles/src/db.rs',
        '        if how.exclusive()\n',
        '        if false && how.exclusive()\n',
        'cardea-handles:exclusive_opens_keep_other_agents_out',
    ),
    (
        'a registration may hand out a handle more than once',
        'crates/handles/src/db.rs',
        '(!n.pending.is_empty()).then(|| n.pending.remove(0))',
        'n.pending.first().copied()',
        'cardea-handles:a_registration_hands_out_each_new_handle_once_and_names_its_event',
    ),
    (
        'CheckEvent may report an unsignalled event as signalled',
        'crates/handles/src/events.rs',
        '        Err(Error::NotReady)\n    }\n\n    /// After a wait notification ran',
        '        Ok(Check::Signaled)\n    }\n\n    /// After a wait notification ran',
        'cardea-handles:an_unfired_timer_is_not_ready',
    ),
    (
        'a wait notification may run at or above its own TPL',
        'crates/handles/src/events.rs',
        '            && x.tpl > cur\n            && let Some(notify) = x.notify',
        '            && let Some(notify) = x.notify',
        'cardea-handles:a_wait_notification_runs_only_below_its_tpl',
    ),
    (
        'notifications of one TPL may run newest first',
        'crates/handles/src/events.rs',
        'a.tpl.cmp(&b.tpl).then(b.queued_at.cmp(&a.queued_at))',
        'a.tpl.cmp(&b.tpl).then(a.queued_at.cmp(&b.queued_at))',
        'cardea-handles:notifications_run_highest_tpl_first_then_in_signal_order',
    ),
    (
        'a late periodic timer may fire a burst',
        'crates/handles/src/events.rs',
        'deadline.saturating_add(missed.saturating_add(1).saturating_mul(period))',
        'deadline.saturating_add(period)',
        'cardea-handles:a_periodic_timer_skips_the_periods_it_missed',
    ),
    (
        'BootNext may still be there while its option runs',
        'crates/bootmgr/src/lib.rs',
        '        p.delete("BootNext");\n        if let Some(n) = boot_next(&next) {\n            try_option(p, n);\n        }',
        '        if let Some(n) = boot_next(&next) {\n            try_option(p, n);\n        }\n        p.delete("BootNext");',
        'cardea-bootmgr:boot_next_goes_first_and_is_removed_before_it_runs',
    ),
    (
        'a disc the platform asked for may wait behind the boot options',
        'crates/bootmgr/src/lib.rs',
        '    if disc_first {\n        for fs in p.read_only_file_systems() {',
        '    if false {\n        for fs in p.read_only_file_systems() {',
        'cardea-bootmgr:a_disc_asked_for_is_tried_before_every_option_and_they_are_kept',
    ),
    (
        'a disc nobody asked for may boot ahead of the installed system',
        'crates/bootmgr/src/lib.rs',
        '    if disc_first {\n        for fs in p.read_only_file_systems() {',
        '    {\n        for fs in p.read_only_file_systems() {',
        'cardea-bootmgr:a_disc_nobody_asked_for_waits_its_turn',
    ),
    (
        'an inactive boot option may run',
        'crates/bootmgr/src/lib.rs',
        '        if !lo.is_active() {\n            return Err(Skip::Inactive);\n        }\n',
        '',
        'cardea-bootmgr:options_the_boot_manager_must_not_run_are_skipped',
    ),
    (
        'an application load option may run as a boot option',
        'crates/bootmgr/src/lib.rs',
        '        if lo.category() != LOAD_OPTION_CATEGORY_BOOT {\n            return Err(Skip::NotBoot);\n        }\n',
        '',
        'cardea-bootmgr:options_the_boot_manager_must_not_run_are_skipped',
    ),
    (
        'a short hard-drive path may match another partition',
        'crates/bootmgr/src/lib.rs',
        '                    .is_some_and(|h| h.identity() == want)',
        '                    .is_some_and(|h| h.number == want.0)',
        'cardea-bootmgr:a_short_hard_drive_path_finds_its_partition_on_any_disk',
    ),
    (
        'a device-only path may boot file systems on other devices',
        'crates/bootmgr/src/lib.rs',
        '        .filter(|fs| devpath::prefix_len(device, fs).is_some())\n',
        '',
        'cardea-bootmgr:a_path_that_names_a_device_boots_its_default_loaders',
    ),
    (
        'the default loaders may keep running after one booted',
        'crates/bootmgr/src/lib.rs',
        '            && p.launch(&path, &[], "the default loader")\n        {\n            break;\n        }',
        '            && p.launch(&path, &[], "the default loader")\n        {\n        }',
        'cardea-bootmgr:without_options_each_file_systems_default_loader_runs_until_one_boots',
    ),
    (
        "the boot manager may overwrite the OS's settings",
        'crates/bootmgr/src/lib.rs',
        '        if keep && p.read(name).is_some() {',
        '        if keep && p.read(name).is_none() {',
        'cardea-bootmgr:globals_are_published_and_settings_kept',
    ),
    (
        'a device path node shorter than its header may be walked',
        'crates/devpath/src/lib.rs',
        '        if len < 4 || len > self.rest.len() {',
        '        if len > self.rest.len() {',
        'kani:cardea-devpath:proofs::a_walk_stays_inside_the_bytes',
    ),
    (
        'a device path node may run past its bytes',
        'crates/devpath/src/lib.rs',
        '        if len < 4 || len > self.rest.len() {',
        '        if len < 4 {',
        'cardea-devpath:a_walk_reports_a_node_that_cannot_be_right_once',
    ),
    (
        'a device path prefix may match a different node',
        'crates/devpath/src/lib.rs',
        '        if mine.bytes != other.bytes {\n            return None;\n        }\n',
        '',
        'cardea-devpath:a_prefix_matches_whole_nodes_only',
    ),
    (
        'an appended device path may be left without its end node',
        'crates/devpath/src/owned.rs',
        '            self.0.try_extend_from_slice(part)?;\n        }\n        self.0.try_extend_from_slice(&END)?;',
        '            self.0.try_extend_from_slice(part)?;\n        }',
        'cardea-devpath:appending_bytes_always_gives_an_ended_path',
    ),
    (
        'a file path may skip a node that names no file',
        'crates/devpath/src/owned.rs',
        '        if !n.is(TYPE_MEDIA, MEDIA_FILEPATH) {\n            return Ok(None);\n        }',
        '        if !n.is(TYPE_MEDIA, MEDIA_FILEPATH) {\n            continue;\n        }',
        'cardea-devpath:a_file_path_joins_its_nodes_with_one_separator',
    ),
    (
        'a section may extend past SizeOfImage',
        'crates/pe/src/lib.rs',
        '            if end > size_of_image {',
        '            if end > size_of_image + 0x1000 {',
        'cardea-pe:rejects_section_outside_image',
    ),
    (
        'a DIR64 relocation may write past the image',
        'crates/pe/src/load.rs',
        'if target.checked_add(8).is_none_or(|e| e > image.len()) {',
        'if target.checked_add(8).is_none_or(|e| e > image.len() + 8) {',
        'cardea-pe:relocation_outside_image_is_an_error',
    ),
    (
        'a field reader may read one byte past the buffer',
        'crates/pe/src/lib.rs',
        '    let end = off.checked_add(4).ok_or(Error::Truncated)?;\n    let b = data.get(off..end)',
        '    let end = off.checked_add(3).ok_or(Error::Truncated)?;\n    let b = data.get(off..end + 1)',
        'kani:cardea-pe:proofs::readers_stay_inside_the_buffer',
    ),
    (
        'a variable store whose Size is off the record grid is opened',
        'crates/varstore/src/lib.rs',
        ' || !size.is_multiple_of(HEADER_ALIGNMENT) {',
        ' {',
        'cardea-varstore:unaligned_size_is_refused',
    ),
    (
        'a damaged variable store header is reformatted',
        'crates/varstore/src/lib.rs',
        '            Err(OpenError::Erased | OpenError::Blank) => {\n',
        '            Err(_) => {\n',
        'cardea-varstore:open_or_format_reformats_only_a_blank_or_erased_store',
    ),
    (
        'a blit whose rectangle misses the surface reads its source from a wrapped offset',
        'crates/gfx/src/framebuffer.rs',
        '    fn blit(&mut self, rect: Rect, src: &[Pixel], src_stride: usize) {\n        let Some(clip) = rect.intersect(&self.bounds()) else {\n            return;\n        };',
        '    fn blit(&mut self, rect: Rect, src: &[Pixel], src_stride: usize) {\n        let clip = rect.intersect(&self.bounds()).unwrap_or_default();',
        'cardea-gfx:rectangles_entirely_off_the_surface_are_ignored',
    ),
    (
        'a loader glancing at the keyboard between long reads reveals the quiet boot',
        'crates/gfx/src/quiet.rs',
        '            Some((start, last)) if now >= last && now - last <= READ_GAP_US => start,',
        '            Some((start, _)) => start,',
        'cardea-gfx:reads_with_long_pauses_between_them_never_reveal',
    ),
    (
        'a short burst of keyboard reads reveals the quiet boot',
        'crates/gfx/src/quiet.rs',
        '        now - start >= READING_US && self.reveal()',
        '        self.reveal()',
        'cardea-gfx:a_short_burst_of_reads_stays_quiet',
    ),
    (
        'a held black screen is shown before the logo goes on it',
        'crates/gfx/src/framebuffer.rs',
        '    pub fn hold(&mut self, rect: Rect) {\n        self.damage.add(rect);\n    }',
        '    pub fn hold(&mut self, rect: Rect) {\n        let _ = self.add(rect, 0);\n    }',
        'cardea-gfx:coalescer_hold_shows_nothing_until_the_next_draw_shows_both',
    ),
    (
        'a logo too tall for the golden section is drawn at the top',
        'crates/gfx/src/bmp.rs',
        '    let y = golden.checked_sub(height / 2).unwrap_or(room / 2);',
        '    let y = golden.checked_sub(height / 2).unwrap_or(0);',
        'cardea-gfx:a_logo_too_tall_for_the_golden_section_is_centred_and_one_too_big_is_refused',
    ),
    (
        'a variable written through a signature check is rewritten without one',
        'crates/varstore/src/lib.rs',
        '        if stored.time_authenticated {\n            return Err(Status::WriteProtected);\n        }',
        '',
        'cardea-varstore:authenticated_variables_are_protected',
    ),
    (
        'a variable is rewritten with different attributes',
        'crates/varstore/src/lib.rs',
        '        if request.attributes.is_some_and(|a| a != stored) {',
        '        if request.attributes.is_some_and(|a| a.non_volatile != stored.non_volatile) {',
        'cardea-varstore:attribute_rules',
    ),
    (
        'a volatile store accepts writes at runtime',
        'crates/varstore/src/lib.rs',
        '(phase == Phase::Runtime && self.volatility == Volatility::Volatile)',
        'false',
        'cardea-varstore:a_volatile_store_is_read_only_at_runtime',
    ),
    (
        'a record with an impossible attribute word is a variable',
        'crates/varstore/src/lib.rs',
        '        self.attributes.is_some() && matches!(self.state, VAR_ADDED | VAR_ADDED_IN_TRANSITION)',
        '        matches!(self.state, VAR_ADDED | VAR_ADDED_IN_TRANSITION)',
        'cardea-varstore:records_with_impossible_attributes_are_not_variables',
    ),
    (
        "a section's raw data may run past the file",
        'crates/pe/src/lib.rs',
        '                if raw_end as usize > data.len() {',
        '                if raw_end as usize > data.len() + 0x1000 {',
        'cardea-pe:rejects_raw_data_past_the_file',
    ),
    (
        'SectionAlignment may be zero',
        'crates/pe/src/lib.rs',
        '        if !section_alignment.is_power_of_two() {',
        '        if section_alignment != 0 && !section_alignment.is_power_of_two() {',
        'cardea-pe:rejects_zero_section_alignment',
    ),
    (
        'a certificate table may overlap the hashed data',
        'crates/pe/src/authenticode.rs',
        '            } else if file_size < hashed + cert_size {',
        '            } else if false {',
        'cardea-pe:certificate_table_overlapping_hashed_data_is_an_error',
    ),
    (
        'a WIN_CERTIFICATE may claim a length past its table',
        'crates/pe/src/authenticode.rs',
        '            if length < WIN_CERTIFICATE_HEADER_SIZE || length > self.table.len() - at {',
        '            if length < WIN_CERTIFICATE_HEADER_SIZE {',
        'cardea-pe:bad_certificate_length_is_reported',
    ),
    (
        'a BMP palette may overlap the pixel array',
        'crates/gfx/src/bmp.rs',
        '            if end > pixel_offset {',
        '            if false {',
        'cardea-gfx:hostile_headers',
    ),
    (
        'a BMP pixel array may run past the file',
        'crates/gfx/src/bmp.rs',
        '            .and_then(|end| raw.get(pixel_offset..end))',
        '            .and_then(|end| raw.get(pixel_offset..end.min(raw.len())))',
        'cardea-gfx:hostile_headers',
    ),
    (
        'a variable name without its NUL is a variable',
        'crates/varstore/src/lib.rs',
        '        (nul == [0, 0]).then_some(body)',
        '        Some(body).filter(|_| nul.len() == 2)',
        'cardea-varstore:malformed_names_are_not_variables',
    ),
    (
        'a second VAR_ADDED copy of a variable is live too',
        'crates/varstore/src/lib.rs',
        '                !self.has_earlier_added_twin(r)\n            } else {',
        '                true\n            } else {',
        'cardea-varstore:two_added_copies_walk_once',
    ),
    (
        'a page count may exceed the address space',
        'crates/memmap/src/lib.rs',
        '        if n == 0 || n > MAX_PAGES {',
        '        if n == 0 {',
        'cardea-memmap:huge_page_counts_are_refused',
    ),
    (
        'a range may run past the end of the address space',
        'crates/memmap/src/lib.rs',
        '        if !start.is_page_aligned() || start.0 + pages.bytes() > MAX_ADDRESS + 1 {',
        '        if !start.is_page_aligned() {',
        'cardea-memmap:addresses_beyond_the_address_space_are_refused',
    ),
    (
        'an image may free memory it did not allocate',
        'crates/memmap/src/lib.rs',
        '        if r.origin != who {\n',
        '        if false {\n',
        'cardea-memmap:images_free_only_their_own_pages',
    ),
    (
        'an image may free firmware memory (proof)',
        'crates/memmap/src/lib.rs',
        '        if r.origin != who {\n',
        '        if false {\n',
        'kani:cardea-memmap:proofs::images_cannot_free_firmware_or_platform_memory',
    ),
    (
        'a split may leave the head overlapping the allocation',
        'crates/memmap/src/lib.rs',
        '            self.regions[i].pages = Pages(head);',
        '            self.regions[i].pages = Pages(head + 1);',
        'kani:cardea-memmap:proofs::allocate_never_wraps_and_keeps_the_invariant',
    ),
    (
        'a retype may answer for a range outside its region',
        'crates/memmap/src/lib.rs',
        '            .position(|r| r.start <= start && end <= r.end())\n            .ok_or(Error::NotFound)?;\n        let r = self.regions[i];\n        if r.kind != from {',
        '            .position(|r| r.start <= start)\n            .ok_or(Error::NotFound)?;\n        let r = self.regions[i];\n        if r.kind != from {',
        'kani:cardea-memmap:proofs::retype_never_wraps_and_keeps_the_invariant',
    ),
    (
        'a day the month does not have is accepted',
        'crates/time/src/lib.rs',
        '            && self.day <= days_in_month(self.year, self.month)\n',
        '            && self.day <= 31\n',
        'cardea-time:invalid_fields_are_refused',
    ),
    (
        'a leap day is lost converting the clock',
        'crates/time/src/lib.rs',
        '    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;',
        '    let doe = yoe * 365 + yoe / 4 + doy;',
        'kani:cardea-time:proofs::pl031_seconds_round_trip',
    ),
    (
        'a FAT chain may be walked past what the entry addresses',
        'crates/fat/src/table.rs',
        '            if walked == limit {',
        '            if walked == limit && limit == u32::MAX {',
        'cardea-fat:long_chains_cost_what_the_entry_addresses',
    ),
    (
        'a cyclic FAT chain may be walked to its limit',
        'crates/fat/src/table.rs',
        '            if n == tortoise {',
        '            if n == tortoise && walked == 0 {',
        'cardea-fat:cluster_chain_cycle',
    ),
    (
        'a fragmented FAT chain may fill memory',
        'crates/fat/src/table.rs',
        '            if chain.extents.len() > MAX_EXTENTS {',
        '            if chain.extents.len() > MAX_EXTENTS << 20 {',
        'cardea-fat:over_fragmented_chain_is_refused',
    ),
    (
        'a listing may walk a whole volume per subdirectory',
        'crates/fat/src/fs.rs',
        '                match self.vol.extents(c, dir_chain_limit(cs)) {',
        '                match self.vol.extents(c, u32::MAX) {',
        'cardea-fat:long_chains_cost_what_the_entry_addresses',
    ),
    (
        'a write may end past u32::MAX',
        'crates/fat/src/fs.rs',
        '            .filter(|&e| e <= u32::MAX as u64)',
        '            .filter(|&e| e <= u32::MAX as u64 + 4)',
        'cardea-fat:write_at_a_position_near_u64_max_is_too_large',
    ),
    (
        'new directory entries may land behind the END marker',
        'crates/fat/src/fs.rs',
        '            if raw.is_end() {\n                at_end = true;\n                break;\n            }',
        '            if raw.is_end() {\n                at_end = true;\n            }',
        'cardea-fat:new_entries_never_land_behind_the_end_marker',
    ),
    (
        'Delete may refuse the root before a read-only handle',
        'crates/fat/src/fs.rs',
        '        if !file.writable || self.read_only {\n            return Err(Error::WriteProtected);\n        }\n        if i == ROOT {\n            return Err(Error::AccessDenied);\n        }',
        '        if i == ROOT {\n            return Err(Error::AccessDenied);\n        }\n        if !file.writable || self.read_only {\n            return Err(Error::WriteProtected);\n        }',
        'cardea-fat:delete_refuses_in_edk2_order',
    ),
    (
        'the FSInfo free count may be written stale',
        'crates/fat/src/table.rs',
        '            let free = self.free_clusters()?;',
        '            let free = 0u32;',
        'cardea-fat:fsinfo_free_count_is_not_trusted_over_the_fat',
    ),
    (
        'a long name may be longer than the format allows',
        'crates/fat/src/fs.rs',
        '                    if len > 0 && len <= name::MAX_LONG {',
        '                    if len > 0 {',
        'cardea-fat:over_long_names_fall_back_to_the_short_name',
    ),
    (
        'an unreadable EBR may discard the primaries',
        'crates/partition/src/mbr.rs',
        '            let Ok(ebr) = read_block(disk, ebr_lba) else {\n                break;\n            };',
        '            let Ok(ebr) = read_block(disk, ebr_lba) else {\n                return Ok(none);\n            };',
        'cardea-partition:ebr_read_error_keeps_the_primaries',
    ),
    (
        'a protective MBR entry may start anywhere',
        'crates/partition/src/mbr.rs',
        '        .any(|e| e.os_type == PROTECTIVE && e.start == 1)',
        '        .any(|e| e.os_type == PROTECTIVE)',
        'cardea-partition:protective_mbr_needs_start_lba_1',
    ),
    (
        'a GPT entry array may be unbounded',
        'crates/partition/src/gpt.rs',
        '|| h.array_bytes() > MAX_ARRAY_BYTES {',
        '|| h.array_bytes() > MAX_ARRAY_BYTES << 40 {',
        'kani:cardea-partition:gpt::proofs::accepted_headers_are_sane',
    ),
    (
        'a GPT entry array may end past the disk',
        'crates/partition/src/gpt.rs',
        '        && array_end <= num_blocks\n',
        '        && array_end <= num_blocks.saturating_add(1)\n',
        'kani:cardea-partition:gpt::proofs::accepted_headers_are_sane',
    ),
    (
        'an El Torito image may run past the disk',
        'crates/partition/src/el_torito.rs',
        '.is_none_or(|end| end > num_blocks)',
        '.is_none_or(|end| end == 0)',
        'cardea-partition:el_torito_entries_outside_the_disk_are_skipped',
    ),
    (
        'an El Torito image past the disk may underflow its size',
        'crates/partition/src/el_torito.rs',
        '                    num_blocks.saturating_sub(start)',
        '                    num_blocks - start',
        'cardea-partition:el_torito_entries_outside_the_disk_are_skipped',
    ),
    (
        'a partition may be empty',
        'crates/partition/src/lib.rs',
        '        let num_blocks = NonZeroU64::new(num_blocks)?;',
        '        let num_blocks = NonZeroU64::new(num_blocks.max(1))?;',
        'kani:cardea-partition:proofs::partitions_are_never_empty_and_end_within_lbas',
    ),
    (
        'a partition may end past the last LBA',
        'crates/partition/src/lib.rs',
        '        start_lba.checked_add(num_blocks.get() - 1)?;',
        '        let _ = start_lba.wrapping_add(num_blocks.get() - 1);',
        'kani:cardea-partition:proofs::partitions_are_never_empty_and_end_within_lbas',
    ),
    (
        'an MBR table may hold overlapping entries',
        'crates/partition/src/mbr.rs',
        '            if other.used() && overlaps(e, other) {\n                return false;\n            }',
        '            if other.used() && overlaps(e, other) {\n                return true;\n            }',
        'kani:cardea-partition:mbr::proofs::accepted_tables_lie_on_the_disk',
    ),
    (
        'a PCR index of 24 may pass',
        'crates/tpm/src/pcr.rs',
        '        if index <= Self::MAX {',
        '        if index <= Self::MAX + 1 {',
        'kani:cardea-tpm:pcr::proofs::new_accepts_exactly_the_24_pcrs',
    ),
    (
        'a PCR value of the wrong size for its bank may be taken as read',
        'crates/tpm/src/command.rs',
        '            Digest::from_bytes(alg, bytes).ok_or(TpmError::Malformed)',
        '            Digest::from_bytes(alg, bytes).or_else(|| Digest::from_bytes(alg, &[0; 64][..alg.digest_size()])).ok_or(TpmError::Malformed)',
        'cardea-tpm:pcr_read_tells_a_missing_bank_from_a_malformed_digest',
    ),
    (
        'a StartupLocality event anywhere in the log may reset PCR 0',
        'crates/tpm/src/eventlog.rs',
        '            if first\n                && event.pcr == 0',
        '            if event.pcr == 0',
        'cardea-tpm:a_startup_locality_event_anywhere_else_is_not_one',
    ),
    (
        'an application image may be measured before ReadyToBoot',
        'crates/tpm/src/tcg2.rs',
        '                self.expect(&[Phase::Booting])?;\n                (PcrIndex::literal(4), ev::EV_EFI_BOOT_SERVICES_APPLICATION)',
        '                (PcrIndex::literal(4), ev::EV_EFI_BOOT_SERVICES_APPLICATION)',
        'cardea-tpm:an_application_before_ready_to_boot_is_refused',
    ),
    (
        'an image whose Authenticode hash fails may be measured anyway',
        'crates/tpm/src/tcg2.rs',
        '        pe.authenticode_update(|d| h.update(d))\n            .map_err(|_| Tcg2Error::Unsupported)?;\n        let digests = h.finalize();\n        let data = ev::image_load_event(',
        '        let _ = pe.authenticode_update(|d| h.update(d));\n        let digests = h.finalize();\n        let data = ev::image_load_event(',
        'cardea-tpm:an_image_that_cannot_be_measured_is_refused',
    ),
    (
        'a full event log may keep every image from loading',
        'crates/tpm/src/tcg2.rs',
        '            Err(Tcg2Error::LogFull) => Ok(()),\n',
        '',
        'cardea-tpm:an_image_is_measured_when_the_log_is_full',
    ),
    (
        'HashLogExtendEvent may take a null DataToHash for an event that hashes it',
        'crates/tpm/src/tcg2.rs',
        '        if event_type != ev::EV_NO_ACTION && !data_present {',
        '        if event_type != ev::EV_NO_ACTION && !data_present && false {',
        'cardea-tpm:hash_log_extend_event_follows_tcg2dxe',
    ),
    (
        'EXTEND_ONLY may extend the PCR for an EV_NO_ACTION event',
        'crates/tpm/src/tcg2.rs',
        '        if e.event_type == ev::EV_NO_ACTION {\n            if !extend_only {',
        '        if e.event_type == ev::EV_NO_ACTION && !extend_only {\n            if !extend_only {',
        'cardea-tpm:hash_log_extend_event_follows_tcg2dxe',
    ),
    (
        'a failed ExitBootServices may go unmeasured',
        'crates/tpm/src/tcg2.rs',
        '        if !succeeded {\n            return self.action(PcrIndex::literal(5), ev::action::EXIT_BOOT_SERVICES_FAILED);\n        }',
        '        if !succeeded {\n            return Ok(());\n        }',
        'cardea-tpm:a_stock_boot_logs_edk2_s_events_in_edk2_s_order_and_replays',
    ),
    (
        'the Secure Boot policy may be measured from empty variables',
        'crates/tpm/src/tcg2.rs',
        '            let data = vars.read(vendor, name).unwrap_or_default();',
        '            let data = Vec::new();\n            let _ = (vendor, name);',
        'cardea-tpm:a_stock_boot_logs_edk2_s_events_in_edk2_s_order_and_replays',
    ),
    (
        'SubmitCommand may take an empty command or response buffer',
        'crates/tpm/src/tcg2.rs',
        '        if cmd.is_empty() || rsp.is_empty() {\n            return Err(Tcg2Error::InvalidParameter);\n        }',
        '',
        'cardea-tpm:submit_command_checks_sizes_and_reports_a_small_buffer',
    ),
    (
        'a response that does not fit may be answered as a device error',
        'crates/tpm/src/tcg2.rs',
        '                TransportFailure::ResponseTooLarge | TransportFailure::CommandNotAccepted => {\n                    Tcg2Error::BufferTooSmall\n                }',
        '                TransportFailure::ResponseTooLarge | TransportFailure::CommandNotAccepted => {\n                    Tcg2Error::Tpm(e)\n                }',
        'cardea-tpm:submit_command_checks_sizes_and_reports_a_small_buffer',
    ),
    (
        'a 1.0 capability structure may keep version 1.1',
        'crates/tpm/src/tcg2.rs',
        '        let version = if n == CAPABILITY_SIZE { [1, 1] } else { [1, 0] };',
        '        let version = [1, 1];',
        'cardea-tpm:capability_bytes_for_each_caller_size',
    ),
    (
        'SetActivePcrBanks may skip its parameter checks',
        'crates/tpm/src/tcg2.rs',
        '        if banks == 0 || banks & !self.capability.supported.bitmap() != 0 {',
        '        if false && banks == 0 || banks & !self.capability.supported.bitmap() != 0 {',
        'cardea-tpm:bank_services_answer_as_edk2_does',
    ),
    (
        "a caller's event may name a PCR that does not exist",
        'crates/tpm/src/tcg2.rs',
        '        let pcr = PcrIndex::new(pcr).ok_or(Tcg2Error::InvalidParameter)?;',
        '        let pcr = PcrIndex::new(pcr % 24).ok_or(Tcg2Error::InvalidParameter)?;',
        'kani:cardea-tpm:tcg2::proofs::a_parsed_event_stays_inside_its_size',
    ),
    (
        "a caller's event data may run past its Size",
        'crates/tpm/src/tcg2.rs',
        '            .filter(|e| *e <= size.max(EVENT_HEADER_SIZE))',
        '',
        'cardea-tpm:events_are_checked_as_tcg2dxe_checks_them',
    ),
    (
        'the log may write one event past its buffer',
        'crates/tpm/src/eventlog.rs',
        '            .filter(|e| *e <= self.buf.len())\n        else {\n            self.truncated = true;\n            return Err(LogError::Full);\n        };\n        self.buf[self.len..self.len + header.len()].copy_from_slice(header);\n        self.buf[self.len + header.len()..end].copy_from_slice(data);\n        self.last = self.len;',
        '            .filter(|e| *e <= self.buf.len() + 1)\n        else {\n            self.truncated = true;\n            return Err(LogError::Full);\n        };\n        self.buf[self.len..self.len + header.len()].copy_from_slice(header);\n        self.buf[self.len + header.len()..end].copy_from_slice(data);\n        self.last = self.len;',
        'kani:cardea-tpm:eventlog::proofs::the_log_never_writes_past_its_buffer',
    ),
    (
        'a response frame may claim a size other than its length',
        'crates/tpm/src/command.rs',
        '    if size != rsp.len() {\n        return Err(Malformed);\n    }',
        '    if size > rsp.len() {\n        return Err(Malformed);\n    }',
        'kani:cardea-tpm:command::proofs::parameters_come_only_from_a_whole_frame',
    ),
    (
        'a used entry may name a descriptor the device does not hold',
        'crates/virtqueue/src/lib.rs',
        '    if id >= size || !outstanding {',
        '    if id >= size {',
        'cardea-virtqueue:a_device_completing_a_buffer_it_does_not_hold_is_malformed',
    ),
    (
        'a used length may exceed the bytes the device could write',
        'crates/virtqueue/src/lib.rs',
        '    if len > writable {',
        '    if len > writable.saturating_add(1) {',
        'kani:cardea-virtqueue:proofs::used_entries_are_accepted_only_when_sound',
    ),
    (
        'a request that timed out may leave the queue live',
        'crates/virtqueue/src/lib.rs',
        '                return Err(self.fail_request(dev, Error::Timeout));',
        '                return Err(Error::Timeout);',
        'cardea-virtqueue:a_timeout_resets_the_device_and_kills_the_queue',
    ),
    (
        'a request may return buffers a device that ignored its reset still writes',
        'crates/virtqueue/src/lib.rs',
        '            return Err(self.fail_request(dev, Error::Timeout));',
        '            return Err(self.kill(dev, Error::Timeout));',
        'cardea-virtqueue:a_request_never_returns_buffers_the_device_may_still_write',
    ),
    (
        'a device may offer fewer descriptors than one request needs',
        'crates/virtqueue/src/lib.rs',
        '        (n >= min).then(|| Layout::for_size(n)).flatten()',
        '        Layout::for_size(n)',
        'cardea-virtqueue:pick_rounds_down_and_requires_the_minimum',
    ),
    (
        'the device may complete a descriptor twice',
        'crates/virtqueue/src/lib.rs',
        '        self.set_held(id, false);\n        Ok(Some((id, len)))',
        '        Ok(Some((id, len)))',
        'cardea-virtqueue:a_device_completing_the_same_buffer_twice_is_malformed',
    ),
    (
        'a Blt rectangle check may wrap past the display',
        'crates/bounds/src/blt.rs',
        '    x <= fw && w <= fw - x && y <= fh && h <= fh - y',
        '    x + w <= fw && y + h <= fh',
        'cardea-bounds:an_origin_past_the_edge_is_refused_without_wrapping',
    ),
    (
        'a Blt buffer offset may wrap',
        'crates/bounds/src/blt.rs',
        '        let last_row = buffer_y.checked_add(h - 1).ok_or(Invalid)?;',
        '        let last_row = buffer_y.wrapping_add(h - 1);',
        'cardea-bounds:buffer_offsets_follow_delta_and_never_wrap',
    ),
    (
        'a block range check may wrap past the disk',
        'crates/bounds/src/block.rs',
        '    if lba > last_block || count - 1 > last_block - lba {',
        '    if lba.wrapping_add(count) > last_block.wrapping_add(1) {',
        'kani:cardea-bounds:block::proofs::ranges_lie_on_the_disk_in_512_byte_blocks',
    ),
    (
        'a disk capacity may wrap',
        'crates/bounds/src/block.rs',
        '    let bytes = sectors.checked_mul(512)?;',
        '    let bytes = sectors.wrapping_mul(512);',
        'cardea-bounds:capacity_is_whole_blocks_that_fit',
    ),
    (
        'an XSDT pointer outside the ACPI window may be followed',
        'crates/acpi/src/lib.rs',
        '        .ok_or(Error::XsdtOutsideWindow)?;\n    let header = off',
        '        .unwrap_or(0);\n    let header = off',
        'cardea-acpi:an_xsdt_outside_the_window_is_refused',
    ),
    (
        'an XSDT may run past the window',
        'crates/acpi/src/lib.rs',
        '        .and_then(|end| window.get(off..end))\n        .ok_or(Error::BadXsdtLength)?;',
        '        .and_then(|end| window.get(off..end.min(window.len())))\n        .ok_or(Error::BadXsdtLength)?;',
        'kani:cardea-acpi:proofs::a_parsed_xsdt_lies_inside_the_window',
    ),
    (
        'an XSDT shorter than its header may be accepted',
        'crates/acpi/src/lib.rs',
        '    if len < HEADER_SIZE || !(len - HEADER_SIZE).is_multiple_of(8) {',
        '    if !len.wrapping_sub(HEADER_SIZE).is_multiple_of(8) {',
        'cardea-acpi:a_broken_xsdt_is_refused',
    ),
    (
        'a device tree may be read past the size its header gives',
        'crates/fdt/src/lib.rs',
        '    let tree = bytes.get(..total).ok_or(Error::TooShort)?;',
        '    let tree = bytes.get(..total.min(bytes.len())).ok_or(Error::TooShort)?;',
        'cardea-fdt:a_broken_header_is_refused',
    ),
    (
        'a device tree block may start inside a token',
        'crates/fdt/src/lib.rs',
        '    if !struct_off.is_multiple_of(4) || !struct_size.is_multiple_of(4) {',
        '    if false {',
        'cardea-fdt:a_block_outside_the_tree_is_refused',
    ),
    (
        'a property length past the structure block may panic the firmware',
        'crates/fdt/src/lib.rs',
        '            let value = structs.get(start..end).ok_or(Error::BadToken)?;',
        '            let value = &structs[start..end];',
        'cardea-fdt:a_broken_token_is_refused',
    ),
    (
        'a property name may lie outside the strings block',
        'crates/fdt/src/lib.rs',
        '                cstr(strings, name_off).ok_or(Error::BadName)?;',
        '                let _ = name_off;',
        'cardea-fdt:a_broken_name_is_refused',
    ),
    (
        'a property may follow a child node',
        'crates/fdt/src/lib.rs',
        '                if depth == 0 || has_child[depth] {',
        '                if depth == 0 {',
        'cardea-fdt:nodes_that_do_not_nest_are_refused',
    ),
    (
        'device tree nodes may nest without bound',
        'crates/fdt/src/lib.rs',
        '                if depth > MAX_DEPTH {',
        '                if depth > MAX_DEPTH + 1 {',
        'cardea-fdt:nesting_is_bounded',
    ),
    (
        'a reg may be read in cells that do not fit',
        'crates/fdt/src/lib.rs',
        '        let fits = (1..=2).contains(&address) && size <= 2;',
        '        let fits = true;',
        'cardea-fdt:a_reg_that_does_not_fit_has_no_entries',
    ),
    (
        "a reg may be read in the root's cells rather than its parent's",
        'crates/fdt/src/lib.rs',
        '                    let parent = self.cells.get(self.depth).copied()?;',
        '                    let parent = Cells::DEFAULT;',
        'cardea-fdt:a_child_reads_reg_in_its_parents_cells',
    ),
    (
        'a nop token may not advance the walk',
        'crates/fdt/src/lib.rs',
        '        NOP => Ok((Token::Nop, body)),',
        '        NOP => Ok((Token::Nop, off)),',
        'kani:cardea-fdt:proofs::a_token_moves_forward_inside_the_block',
    ),
]


# The firmware a `hostile:` witness builds and boots; never the image `scripts/build.sh` leaves
# for people.
HOSTILE_FD = 'out/sabotage.fd'


def witness(w):
    if w.startswith('hostile:'):
        return ['bash', '-c', f'CARDEA_OUT={HOSTILE_FD} scripts/build.sh && '
                f'CARDEA_FD={HOSTILE_FD} CARDEA_SERIAL=out/sabotage-serial.log '
                'harness/hostile/run.sh 90']
    if w.startswith('kani:'):
        package, harness = w[5:].split(':', 1)
        return ['cargo', 'kani', '-p', package, '--harness', harness, '--exact']
    if w.startswith('oom:'):
        harness, test = w[4:].split(':', 1)
        return ['cargo', 'test', '--quiet', '--target-dir', 'target/oom', '--manifest-path',
                f'harness/{harness}-oom/Cargo.toml', test]
    if w.startswith('lint:'):
        package = w[5:]
        target = ['--target', 'aarch64-unknown-none'] if package == 'cardea' else []
        return ['cargo', 'clippy', '-p', package, *target, '--', '-D', 'warnings']
    package, test = w.split(':', 1)
    return ['cargo', 'test', '--quiet', '-p', package, test]


def ran_something(w, out):
    """Whether the witness checked anything: a proof Kani verified (or failed to), or at
    least one test the filter selected."""
    if w.startswith('kani:'):
        return 'VERIFICATION:-' in out
    if w.startswith('hostile:'):
        return 'hostile: start' in out or 'could not compile' in out
    if w.startswith('lint:'):
        return 'could not compile' in out or 'Finished' in out
    if w.startswith('oom:') and 'memory allocation of' in out:
        # An infallible allocation refused aborts the test binary before it reports.
        return True
    counts = re.findall(r'test result: \w+\. (\d+) passed; (\d+) failed', out)
    # A build that fails runs no test at all: that is the sabotage caught at compile time.
    return 'could not compile' in out or any(int(p) + int(f) > 0 for p, f in counts)


def run(argv):
    """The witness's exit code and output, or None for the code when it ran past
    `WITNESS_TIMEOUT`. It runs in a session of its own, so a timeout kills the test binary
    cargo started, not only cargo."""
    p = subprocess.Popen(argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         start_new_session=True, text=True)
    try:
        out, _ = p.communicate(timeout=WITNESS_TIMEOUT)
        return p.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate()
        return None, out


def main(patterns):
    chosen = [s for s in SABOTAGES if not patterns or any(p in s[0] for p in patterns)]
    bad = []
    for name, path, old, _, _ in chosen:
        n = (ROOT / path).read_text().count(old)
        if n != 1:
            bad.append(f'{name}: {path} has {n} matches for its target')
    if bad:
        sys.exit('\n'.join(bad))
    unproven = []
    for name, path, old, new, w in chosen:
        f = ROOT / path
        clean = f.read_text()
        f.write_text(clean.replace(old, new))
        try:
            code, out = run(witness(w))
        finally:
            f.write_text(clean)
        if code is None:
            verdict = 'TIMEOUT'
        elif not ran_something(w, out):
            verdict = 'NO-WITNESS'
        elif w.startswith('hostile:'):
            # The run as a whole may fail for another case; this one must not have passed.
            verdict = 'SURVIVED' if f'hostile: PASS {w[8:]}' in out else 'RED'
        else:
            verdict = 'RED' if code != 0 else 'SURVIVED'
        print(f'{verdict:9} {name}  [{w}]', flush=True)
        if verdict != 'RED':
            unproven.append(name)
    if unproven:
        sys.exit(f'{len(unproven)} sabotage(s) survived, timed out or had no witness')


if __name__ == '__main__':
    main(sys.argv[1:])
