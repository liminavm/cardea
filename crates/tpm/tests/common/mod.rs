// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Test doubles: the crate's mock TIS register file and clock, and janus as a TPM.

#![allow(dead_code, unused_imports)]

use cardea_tpm::Transport;
pub use cardea_tpm::mock::{Backend, Clock, Faults, MockTis, Phase};

/// The platform janus runs on: deterministic randomness, a clock that advances per reading.
pub struct TestPlatform {
    state: u64,
    now: u64,
}

impl TestPlatform {
    pub fn new() -> Self {
        TestPlatform {
            state: 0x9E37_79B9_7F4A_7C15,
            now: 0,
        }
    }
}

impl janus::Platform for TestPlatform {
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *b = self.state as u8;
        }
    }

    fn now_ms(&mut self) -> u64 {
        self.now += 1;
        self.now
    }

    fn self_tests(&mut self) -> janus::SelfTests {
        janus::SelfTests::Skip
    }
}

/// A janus TPM, newly manufactured, waiting for `TPM2_Startup`.
pub fn janus() -> janus::Janus<TestPlatform> {
    janus::Janus::manufacture(TestPlatform::new())
}

/// janus as a [`Transport`], without any interface in between.
pub struct Direct(pub janus::Janus<TestPlatform>);

impl Transport for Direct {
    type Error = ();

    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> Result<usize, ()> {
        let r = self.0.execute(janus::Locality::ZERO, cmd);
        rsp.get_mut(..r.len()).ok_or(())?.copy_from_slice(&r);
        Ok(r.len())
    }
}
