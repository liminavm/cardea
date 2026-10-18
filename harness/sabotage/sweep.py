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
        '        if r.origin != who || who == Origin::Free || who == Origin::Platform {',
        '        if who == Origin::Free {',
        'cardea-memmap:images_free_only_their_own_pages',
    ),
    (
        'an image may free firmware memory (proof)',
        'crates/memmap/src/lib.rs',
        '        if r.origin != who || who == Origin::Free || who == Origin::Platform {',
        '        if who == Origin::Free {',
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
