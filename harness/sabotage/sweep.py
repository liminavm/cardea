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

A witness is `<package>:<cargo test filter>`, or `kani:<package>:<harness>` for one Kani proof,
named as `cargo kani list` names it (`module::proofs::name`). A witness that runs past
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
        '                return Err(self.kill(dev, Error::Timeout));',
        '                return Err(Error::Timeout);',
        'cardea-virtqueue:a_timeout_resets_the_device_and_kills_the_queue',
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
        'kani:cardea-bounds:blt::proofs::planned_pixels_are_inside_the_display_and_offsets_fit',
    ),
    (
        'a Blt buffer offset may wrap',
        'crates/bounds/src/blt.rs',
        '        let last_row = buffer_y.checked_add(h - 1).ok_or(Invalid)?;',
        '        let last_row = buffer_y.wrapping_add(h - 1);',
        'kani:cardea-bounds:blt::proofs::planned_pixels_are_inside_the_display_and_offsets_fit',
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
        '    if len < HEADER_SIZE - 1 || !len.abs_diff(HEADER_SIZE).is_multiple_of(8) {',
        'cardea-acpi:a_broken_xsdt_is_refused',
    ),
]


def witness(w):
    if w.startswith('kani:'):
        package, harness = w[5:].split(':', 1)
        return ['cargo', 'kani', '-p', package, '--harness', harness, '--exact']
    package, test = w.split(':', 1)
    return ['cargo', 'test', '--quiet', '-p', package, test]


def ran_something(w, out):
    """Whether the witness checked anything: a proof Kani verified (or failed to), or at
    least one test the filter selected."""
    if w.startswith('kani:'):
        return 'VERIFICATION:-' in out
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
        else:
            verdict = 'RED' if code != 0 else 'SURVIVED'
        print(f'{verdict:9} {name}  [{w}]', flush=True)
        if verdict != 'RED':
            unproven.append(name)
    if unproven:
        sys.exit(f'{len(unproven)} sabotage(s) survived, timed out or had no witness')


if __name__ == '__main__':
    main(sys.argv[1:])
