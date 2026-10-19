// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The TIS driver against a mock register file: bursts, the state the device is left in, and
//! every way a transaction can fail without hanging or panicking.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod common;

use cardea_tpm::tis::{Tis, TisError, timeout};
use cardea_tpm::{Transport, tis::Mmio};
use common::{Clock, MockTis, Phase};

/// Startup(CLEAR).
const STARTUP: [u8; 12] = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x44, 0, 0];

/// A backend answering every command with a 23-byte response that echoes its first 13 bytes.
fn echo(cmd: &[u8]) -> Vec<u8> {
    let mut r = vec![0x80, 0x01, 0, 0, 0, 23, 0, 0, 0, 0];
    r.extend((0..13).map(|i| cmd.get(i).copied().unwrap_or(0xEE)));
    r
}

type Echo = fn(&[u8]) -> Vec<u8>;

fn mock() -> MockTis<Echo> {
    MockTis::new(echo as Echo)
}

#[test]
fn a_command_round_trips_in_bursts_and_leaves_the_tpm_ready() {
    for burst in [1, 3, 7, 64, 4096] {
        let mut dev = mock();
        dev.burst = burst;
        let mut clock = Clock::default();
        let mut tis = Tis::new(&mut dev, &mut clock);
        let mut rsp = [0u8; 64];
        let n = tis.transmit(&STARTUP, &mut rsp).unwrap();
        assert_eq!(&rsp[..n], &echo(&STARTUP)[..], "burst {burst}");
        assert_eq!(dev.executed, vec![STARTUP.to_vec()]);
        assert_eq!(dev.phase, Phase::Ready, "commandReady after the response");
        assert!(dev.active, "the locality is kept for the next command");
    }
}

#[test]
fn consecutive_commands_reuse_the_locality() {
    let mut dev = mock();
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    let mut rsp = [0u8; 64];
    for _ in 0..3 {
        tis.transmit(&STARTUP, &mut rsp).unwrap();
    }
    tis.relinquish_locality();
    assert_eq!(dev.executed.len(), 3);
    assert!(!dev.active);
    assert_eq!(clock.waited_us, 0, "a responsive TPM needs no waiting");
}

#[test]
fn a_malformed_command_never_reaches_the_device() {
    let mut dev = mock();
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    let mut rsp = [0u8; 64];
    let mut lying = STARTUP;
    lying[5] = 13;
    for cmd in [&STARTUP[..9], &lying[..], &[0u8; 0][..]] {
        assert_eq!(tis.transmit(cmd, &mut rsp), Err(TisError::InvalidCommand));
    }
    assert_eq!(dev.accesses, 0);
}

#[test]
fn an_absent_device_is_not_present() {
    let mut dev = mock();
    dev.faults.absent = true;
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    assert!(!tis.is_present());
    assert_eq!(
        tis.transmit(&STARTUP, &mut [0; 64]),
        Err(TisError::NotPresent)
    );
}

#[test]
fn a_locality_never_granted_times_out_after_timeout_a() {
    let mut dev = mock();
    dev.faults.never_grant = true;
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    assert_eq!(tis.request_locality(), Err(TisError::LocalityTimeout));
    assert!(clock.waited_us >= u64::from(timeout::A));
    assert!(clock.waited_us < u64::from(timeout::A) + 100);
}

#[test]
fn a_tpm_that_never_answers_times_out_and_is_reset_to_ready() {
    let mut dev = mock();
    dev.faults.never_respond = true;
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    assert_eq!(
        tis.transmit(&STARTUP, &mut [0; 64]),
        Err(TisError::ResponseTimeout)
    );
    assert!(clock.waited_us >= u64::from(timeout::MAX));
    assert_eq!(dev.phase, Phase::Ready);
}

#[test]
fn a_response_larger_than_the_buffer_is_refused_and_dropped() {
    let mut dev = mock();
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    assert_eq!(
        tis.transmit(&STARTUP, &mut [0; 22]),
        Err(TisError::ResponseTooLarge { size: 23 })
    );
    // The next command works: the unread response did not linger.
    let mut rsp = [0u8; 64];
    let n = tis.transmit(&STARTUP, &mut rsp).unwrap();
    assert_eq!(n, 23);
}

#[test]
fn a_response_shorter_than_its_header_says_is_invalid() {
    let mut dev = mock();
    dev.faults.short_response = true;
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    assert_eq!(
        tis.transmit(&STARTUP, &mut [0; 64]),
        Err(TisError::InvalidResponse)
    );
    assert!(
        clock.waited_us < 1000,
        "detected without waiting out a timeout"
    );
}

#[test]
fn a_response_header_claiming_less_than_a_header_is_invalid() {
    let mut dev = MockTis::new(|_: &[u8]| vec![0x80, 0x01, 0, 0, 0, 4, 0, 0, 0, 0]);
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    assert_eq!(
        tis.transmit(&STARTUP, &mut [0; 64]),
        Err(TisError::InvalidResponse)
    );
}

#[test]
fn a_command_the_tpm_cannot_hold_is_not_accepted() {
    let mut dev = mock();
    dev.capacity = 8;
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    // The mock stops taking bytes at its capacity and stops expecting: the driver then finds
    // its burst count at 0, and gives up instead of hanging.
    let r = tis.transmit(&STARTUP, &mut [0; 64]);
    assert!(
        matches!(
            r,
            Err(TisError::BurstTimeout | TisError::CommandNotAccepted)
        ),
        "{r:?}"
    );
    assert!(dev.executed.is_empty());
}

#[test]
fn identity_registers_are_readable() {
    let mut dev = mock();
    let mut clock = Clock::default();
    let mut tis = Tis::new(&mut dev, &mut clock);
    assert!(tis.is_present());
    tis.request_locality().unwrap();
    let _ = tis.did_vid();
    assert_ne!(tis.mmio().read8(0), 0xFF);
}
