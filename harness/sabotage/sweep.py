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
