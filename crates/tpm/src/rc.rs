// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! `TPM_RC` response codes (TPM 2.0 Library Part 2 §6.6, `MdePkg/Include/IndustryStandard/Tpm20.h`).

/// A `TPM_RC` a TPM answered with. Built from the wire by [`ResponseCode::new`]; compared
/// against the constants below (after [`ResponseCode::base`] for a format-1 code).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseCode(u32);

/// What a format-1 response code points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    /// The n-th handle (1-based) of the command.
    Handle(u8),
    /// The n-th parameter (1-based).
    Parameter(u8),
    /// The n-th session (1-based).
    Session(u8),
    /// No position.
    None,
}

impl ResponseCode {
    /// A code as the TPM sent it.
    pub const fn new(raw: u32) -> ResponseCode {
        ResponseCode(raw)
    }

    /// The code on the wire.
    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn is_success(self) -> bool {
        self.0 == 0
    }

    pub const SUCCESS: ResponseCode = ResponseCode(0x000);
    pub const BAD_TAG: ResponseCode = ResponseCode(0x01E);
    pub const INITIALIZE: ResponseCode = ResponseCode(0x100);
    pub const FAILURE: ResponseCode = ResponseCode(0x101);
    pub const SEQUENCE: ResponseCode = ResponseCode(0x103);
    pub const DISABLED: ResponseCode = ResponseCode(0x120);
    pub const EXCLUSIVE: ResponseCode = ResponseCode(0x121);
    pub const AUTH_TYPE: ResponseCode = ResponseCode(0x124);
    pub const AUTH_MISSING: ResponseCode = ResponseCode(0x125);
    pub const POLICY: ResponseCode = ResponseCode(0x126);
    pub const PCR: ResponseCode = ResponseCode(0x127);
    pub const PCR_CHANGED: ResponseCode = ResponseCode(0x128);
    pub const UPGRADE: ResponseCode = ResponseCode(0x12D);
    pub const REBOOT: ResponseCode = ResponseCode(0x130);
    pub const COMMAND_SIZE: ResponseCode = ResponseCode(0x142);
    pub const COMMAND_CODE: ResponseCode = ResponseCode(0x143);
    pub const AUTHSIZE: ResponseCode = ResponseCode(0x144);
    pub const AUTH_CONTEXT: ResponseCode = ResponseCode(0x145);
    pub const NEEDS_TEST: ResponseCode = ResponseCode(0x153);
    pub const NO_RESULT: ResponseCode = ResponseCode(0x154);
    pub const SENSITIVE: ResponseCode = ResponseCode(0x155);

    /// Format-1 error numbers, before the position bits are added.
    pub const ASYMMETRIC: ResponseCode = ResponseCode(0x081);
    pub const ATTRIBUTES: ResponseCode = ResponseCode(0x082);
    pub const HASH: ResponseCode = ResponseCode(0x083);
    pub const VALUE: ResponseCode = ResponseCode(0x084);
    pub const HIERARCHY: ResponseCode = ResponseCode(0x085);
    pub const KEY_SIZE: ResponseCode = ResponseCode(0x087);
    pub const MGF: ResponseCode = ResponseCode(0x088);
    pub const MODE: ResponseCode = ResponseCode(0x089);
    pub const TYPE: ResponseCode = ResponseCode(0x08A);
    pub const HANDLE: ResponseCode = ResponseCode(0x08B);
    pub const KDF: ResponseCode = ResponseCode(0x08C);
    pub const RANGE: ResponseCode = ResponseCode(0x08D);
    pub const AUTH_FAIL: ResponseCode = ResponseCode(0x08E);
    pub const NONCE: ResponseCode = ResponseCode(0x08F);
    pub const PP: ResponseCode = ResponseCode(0x090);
    pub const SCHEME: ResponseCode = ResponseCode(0x092);
    pub const SIZE: ResponseCode = ResponseCode(0x095);
    pub const SYMMETRIC: ResponseCode = ResponseCode(0x096);
    pub const TAG: ResponseCode = ResponseCode(0x097);
    pub const SELECTOR: ResponseCode = ResponseCode(0x098);
    pub const INSUFFICIENT: ResponseCode = ResponseCode(0x09A);
    pub const SIGNATURE: ResponseCode = ResponseCode(0x09B);
    pub const KEY: ResponseCode = ResponseCode(0x09C);
    pub const POLICY_FAIL: ResponseCode = ResponseCode(0x09D);
    pub const INTEGRITY: ResponseCode = ResponseCode(0x09F);
    pub const TICKET: ResponseCode = ResponseCode(0x0A0);
    pub const BAD_AUTH: ResponseCode = ResponseCode(0x0A2);
    pub const EXPIRED: ResponseCode = ResponseCode(0x0A3);
    pub const POLICY_CC: ResponseCode = ResponseCode(0x0A4);
    pub const BINDING: ResponseCode = ResponseCode(0x0A5);
    pub const CURVE: ResponseCode = ResponseCode(0x0A6);
    pub const ECC_POINT: ResponseCode = ResponseCode(0x0A7);

    /// Warnings (format 0 with the severity bit).
    pub const CONTEXT_GAP: ResponseCode = ResponseCode(0x901);
    pub const OBJECT_MEMORY: ResponseCode = ResponseCode(0x902);
    pub const SESSION_MEMORY: ResponseCode = ResponseCode(0x903);
    pub const MEMORY: ResponseCode = ResponseCode(0x904);
    pub const SESSION_HANDLES: ResponseCode = ResponseCode(0x905);
    pub const OBJECT_HANDLES: ResponseCode = ResponseCode(0x906);
    pub const LOCALITY: ResponseCode = ResponseCode(0x907);
    pub const YIELDED: ResponseCode = ResponseCode(0x908);
    pub const CANCELED: ResponseCode = ResponseCode(0x909);
    pub const TESTING: ResponseCode = ResponseCode(0x90A);
    pub const NV_RATE: ResponseCode = ResponseCode(0x920);
    pub const LOCKOUT: ResponseCode = ResponseCode(0x921);
    pub const RETRY: ResponseCode = ResponseCode(0x922);
    pub const NV_UNAVAILABLE: ResponseCode = ResponseCode(0x923);

    /// Format 1 carries a handle, parameter or session position (Part 2 §6.6.2).
    pub const fn is_format1(self) -> bool {
        self.0 & 0x080 != 0
    }

    /// The code without its position: what to compare against the constants above.
    pub const fn base(self) -> ResponseCode {
        if self.is_format1() {
            ResponseCode(self.0 & 0x0BF)
        } else {
            self
        }
    }

    /// A format-0 warning: the command was not executed and may be retried as it is
    /// (`TPM_RC_RETRY`, `TPM_RC_TESTING`, `TPM_RC_YIELDED`, ...).
    pub const fn is_warning(self) -> bool {
        !self.is_format1() && self.0 & 0x900 == 0x900
    }

    /// A vendor-defined format-0 code.
    pub const fn is_vendor(self) -> bool {
        !self.is_format1() && self.0 & 0x500 == 0x500
    }

    pub const fn subject(self) -> Subject {
        if !self.is_format1() {
            return Subject::None;
        }
        let n = ((self.0 >> 8) & 0xF) as u8;
        if self.0 & 0x040 != 0 {
            Subject::Parameter(n)
        } else if n & 0x8 != 0 {
            Subject::Session(n & 0x7)
        } else if n != 0 {
            Subject::Handle(n)
        } else {
            Subject::None
        }
    }

    const fn name(self) -> Option<&'static str> {
        Some(match self.base() {
            Self::BAD_TAG => "BAD_TAG",
            Self::INITIALIZE => "INITIALIZE",
            Self::FAILURE => "FAILURE",
            Self::SEQUENCE => "SEQUENCE",
            Self::DISABLED => "DISABLED",
            Self::EXCLUSIVE => "EXCLUSIVE",
            Self::AUTH_TYPE => "AUTH_TYPE",
            Self::AUTH_MISSING => "AUTH_MISSING",
            Self::POLICY => "POLICY",
            Self::PCR => "PCR",
            Self::PCR_CHANGED => "PCR_CHANGED",
            Self::UPGRADE => "UPGRADE",
            Self::REBOOT => "REBOOT",
            Self::COMMAND_SIZE => "COMMAND_SIZE",
            Self::COMMAND_CODE => "COMMAND_CODE",
            Self::AUTHSIZE => "AUTHSIZE",
            Self::AUTH_CONTEXT => "AUTH_CONTEXT",
            Self::NEEDS_TEST => "NEEDS_TEST",
            Self::NO_RESULT => "NO_RESULT",
            Self::SENSITIVE => "SENSITIVE",
            Self::ASYMMETRIC => "ASYMMETRIC",
            Self::ATTRIBUTES => "ATTRIBUTES",
            Self::HASH => "HASH",
            Self::VALUE => "VALUE",
            Self::HIERARCHY => "HIERARCHY",
            Self::KEY_SIZE => "KEY_SIZE",
            Self::MGF => "MGF",
            Self::MODE => "MODE",
            Self::TYPE => "TYPE",
            Self::HANDLE => "HANDLE",
            Self::KDF => "KDF",
            Self::RANGE => "RANGE",
            Self::AUTH_FAIL => "AUTH_FAIL",
            Self::NONCE => "NONCE",
            Self::PP => "PP",
            Self::SCHEME => "SCHEME",
            Self::SIZE => "SIZE",
            Self::SYMMETRIC => "SYMMETRIC",
            Self::TAG => "TAG",
            Self::SELECTOR => "SELECTOR",
            Self::INSUFFICIENT => "INSUFFICIENT",
            Self::SIGNATURE => "SIGNATURE",
            Self::KEY => "KEY",
            Self::POLICY_FAIL => "POLICY_FAIL",
            Self::INTEGRITY => "INTEGRITY",
            Self::TICKET => "TICKET",
            Self::BAD_AUTH => "BAD_AUTH",
            Self::EXPIRED => "EXPIRED",
            Self::POLICY_CC => "POLICY_CC",
            Self::BINDING => "BINDING",
            Self::CURVE => "CURVE",
            Self::ECC_POINT => "ECC_POINT",
            Self::CONTEXT_GAP => "CONTEXT_GAP",
            Self::OBJECT_MEMORY => "OBJECT_MEMORY",
            Self::SESSION_MEMORY => "SESSION_MEMORY",
            Self::MEMORY => "MEMORY",
            Self::SESSION_HANDLES => "SESSION_HANDLES",
            Self::OBJECT_HANDLES => "OBJECT_HANDLES",
            Self::LOCALITY => "LOCALITY",
            Self::YIELDED => "YIELDED",
            Self::CANCELED => "CANCELED",
            Self::TESTING => "TESTING",
            Self::NV_RATE => "NV_RATE",
            Self::LOCKOUT => "LOCKOUT",
            Self::RETRY => "RETRY",
            Self::NV_UNAVAILABLE => "NV_UNAVAILABLE",
            _ => return None,
        })
    }
}

impl core::fmt::Debug for ResponseCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TPM_RC({:#05x}", self.0)?;
        if let Some(n) = self.name() {
            write!(f, " {n}")?;
        }
        match self.subject() {
            Subject::Handle(n) => write!(f, " handle {n}")?,
            Subject::Parameter(n) => write!(f, " parameter {n}")?,
            Subject::Session(n) => write!(f, " session {n}")?,
            Subject::None => {}
        }
        write!(f, ")")
    }
}

impl core::fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "test code: allocation failure is not what it tests"
)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn format1_codes_decode_their_position() {
        // TPM_RC_HASH on parameter 1: 0x080 | 0x003 | P | (1 << 8).
        let rc = ResponseCode::new(0x1C3);
        assert!(rc.is_format1());
        assert_eq!(rc.base(), ResponseCode::HASH);
        assert_eq!(rc.subject(), Subject::Parameter(1));
        assert_eq!(format!("{rc:?}"), "TPM_RC(0x1c3 HASH parameter 1)");
        // TPM_RC_VALUE on handle 1.
        assert_eq!(ResponseCode::new(0x184).subject(), Subject::Handle(1));
        // TPM_RC_AUTH_FAIL on session 1.
        let rc = ResponseCode::new(0x98E);
        assert_eq!(rc.base(), ResponseCode::AUTH_FAIL);
        assert_eq!(rc.subject(), Subject::Session(1));
        assert!(!rc.is_warning());
    }

    #[test]
    fn format0_codes_and_warnings() {
        let rc = ResponseCode::INITIALIZE;
        assert!(!rc.is_format1());
        assert_eq!(rc.subject(), Subject::None);
        assert!(ResponseCode::RETRY.is_warning());
        assert!(ResponseCode::TESTING.is_warning());
        assert!(!ResponseCode::COMMAND_CODE.is_warning());
        assert_eq!(
            format!("{:?}", ResponseCode::COMMAND_CODE),
            "TPM_RC(0x143 COMMAND_CODE)"
        );
    }
}
