// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! `TPM_RC` response codes (TPM 2.0 Library Part 2 §6.6, `MdePkg/Include/IndustryStandard/Tpm20.h`).

/// A non-zero `TPM_RC` a TPM answered with.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseCode(pub u32);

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
    pub const SUCCESS: u32 = 0x000;
    pub const BAD_TAG: u32 = 0x01E;
    pub const INITIALIZE: u32 = 0x100;
    pub const FAILURE: u32 = 0x101;
    pub const SEQUENCE: u32 = 0x103;
    pub const DISABLED: u32 = 0x120;
    pub const EXCLUSIVE: u32 = 0x121;
    pub const AUTH_TYPE: u32 = 0x124;
    pub const AUTH_MISSING: u32 = 0x125;
    pub const POLICY: u32 = 0x126;
    pub const PCR: u32 = 0x127;
    pub const PCR_CHANGED: u32 = 0x128;
    pub const UPGRADE: u32 = 0x12D;
    pub const REBOOT: u32 = 0x130;
    pub const COMMAND_SIZE: u32 = 0x142;
    pub const COMMAND_CODE: u32 = 0x143;
    pub const AUTHSIZE: u32 = 0x144;
    pub const AUTH_CONTEXT: u32 = 0x145;
    pub const NEEDS_TEST: u32 = 0x153;
    pub const NO_RESULT: u32 = 0x154;
    pub const SENSITIVE: u32 = 0x155;

    /// Format-1 error numbers, before the position bits are added.
    pub const ASYMMETRIC: u32 = 0x081;
    pub const ATTRIBUTES: u32 = 0x082;
    pub const HASH: u32 = 0x083;
    pub const VALUE: u32 = 0x084;
    pub const HIERARCHY: u32 = 0x085;
    pub const KEY_SIZE: u32 = 0x087;
    pub const MGF: u32 = 0x088;
    pub const MODE: u32 = 0x089;
    pub const TYPE: u32 = 0x08A;
    pub const HANDLE: u32 = 0x08B;
    pub const KDF: u32 = 0x08C;
    pub const RANGE: u32 = 0x08D;
    pub const AUTH_FAIL: u32 = 0x08E;
    pub const NONCE: u32 = 0x08F;
    pub const PP: u32 = 0x090;
    pub const SCHEME: u32 = 0x092;
    pub const SIZE: u32 = 0x095;
    pub const SYMMETRIC: u32 = 0x096;
    pub const TAG: u32 = 0x097;
    pub const SELECTOR: u32 = 0x098;
    pub const INSUFFICIENT: u32 = 0x09A;
    pub const SIGNATURE: u32 = 0x09B;
    pub const KEY: u32 = 0x09C;
    pub const POLICY_FAIL: u32 = 0x09D;
    pub const INTEGRITY: u32 = 0x09F;
    pub const TICKET: u32 = 0x0A0;
    pub const BAD_AUTH: u32 = 0x0A2;
    pub const EXPIRED: u32 = 0x0A3;
    pub const POLICY_CC: u32 = 0x0A4;
    pub const BINDING: u32 = 0x0A5;
    pub const CURVE: u32 = 0x0A6;
    pub const ECC_POINT: u32 = 0x0A7;

    /// Warnings (format 0 with the severity bit).
    pub const CONTEXT_GAP: u32 = 0x901;
    pub const OBJECT_MEMORY: u32 = 0x902;
    pub const SESSION_MEMORY: u32 = 0x903;
    pub const MEMORY: u32 = 0x904;
    pub const SESSION_HANDLES: u32 = 0x905;
    pub const OBJECT_HANDLES: u32 = 0x906;
    pub const LOCALITY: u32 = 0x907;
    pub const YIELDED: u32 = 0x908;
    pub const CANCELED: u32 = 0x909;
    pub const TESTING: u32 = 0x90A;
    pub const NV_RATE: u32 = 0x920;
    pub const LOCKOUT: u32 = 0x921;
    pub const RETRY: u32 = 0x922;
    pub const NV_UNAVAILABLE: u32 = 0x923;

    /// Format 1 carries a handle, parameter or session position (Part 2 §6.6.2).
    pub const fn is_format1(self) -> bool {
        self.0 & 0x080 != 0
    }

    /// The code without its position: what to compare against the constants above.
    pub const fn base(self) -> u32 {
        if self.is_format1() {
            self.0 & 0x0BF
        } else {
            self.0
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
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn format1_codes_decode_their_position() {
        // TPM_RC_HASH on parameter 1: 0x080 | 0x003 | P | (1 << 8).
        let rc = ResponseCode(0x1C3);
        assert!(rc.is_format1());
        assert_eq!(rc.base(), ResponseCode::HASH);
        assert_eq!(rc.subject(), Subject::Parameter(1));
        assert_eq!(format!("{rc:?}"), "TPM_RC(0x1c3 HASH parameter 1)");
        // TPM_RC_VALUE on handle 1.
        assert_eq!(ResponseCode(0x184).subject(), Subject::Handle(1));
        // TPM_RC_AUTH_FAIL on session 1.
        let rc = ResponseCode(0x98E);
        assert_eq!(rc.base(), ResponseCode::AUTH_FAIL);
        assert_eq!(rc.subject(), Subject::Session(1));
        assert!(!rc.is_warning());
    }

    #[test]
    fn format0_codes_and_warnings() {
        let rc = ResponseCode(ResponseCode::INITIALIZE);
        assert!(!rc.is_format1());
        assert_eq!(rc.subject(), Subject::None);
        assert!(ResponseCode(ResponseCode::RETRY).is_warning());
        assert!(ResponseCode(ResponseCode::TESTING).is_warning());
        assert!(!ResponseCode(ResponseCode::COMMAND_CODE).is_warning());
        assert_eq!(
            format!("{:?}", ResponseCode(ResponseCode::COMMAND_CODE)),
            "TPM_RC(0x143 COMMAND_CODE)"
        );
    }
}
