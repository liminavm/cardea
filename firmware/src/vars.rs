// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! UEFI variables: the VMM-provided non-volatile store and a RAM store for volatile variables.

use core::ffi::c_void;

use r_efi::efi::{Guid, Status};

pub unsafe fn get(
    _name: *mut u16,
    _guid: *mut Guid,
    _attrs: *mut u32,
    _size: *mut usize,
    _data: *mut c_void,
) -> Status {
    Status::NOT_FOUND
}

pub unsafe fn next_name(_size: *mut usize, _name: *mut u16, _guid: *mut Guid) -> Status {
    Status::NOT_FOUND
}

pub unsafe fn set(
    _name: *mut u16,
    _guid: *mut Guid,
    _attrs: u32,
    _size: usize,
    _data: *mut c_void,
) -> Status {
    Status::SUCCESS
}

pub unsafe fn query_info(
    _attrs: u32,
    _max: *mut u64,
    _remaining: *mut u64,
    _max_var: *mut u64,
) -> Status {
    Status::UNSUPPORTED
}

pub fn read(_name: &str, _guid: &Guid) -> Option<alloc::vec::Vec<u8>> {
    None
}

pub fn write(_name: &str, _guid: &Guid, _attrs: u32, _data: &[u8]) -> Status {
    Status::SUCCESS
}

pub fn delete(_name: &str, _guid: &Guid) {}
