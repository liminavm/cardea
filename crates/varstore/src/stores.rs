// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The two stores a firmware keeps (UEFI 2.10 §8.2): a non-volatile one and a volatile one, as
//! the variable services see them. A variable lives in exactly one: lookups try the volatile
//! store first, enumeration walks the volatile store and then the non-volatile one, and a write
//! that would move a variable between them is refused, as its attributes would no longer match.

use crate::policy;
use crate::{
    EFI_GLOBAL_VARIABLE, EFI_VARIABLE_NON_VOLATILE, Guid, Phase, Request, Status, VarStore,
    Variable, VariableInfo,
};

pub struct Stores<'a> {
    pub nv: VarStore<'a>,
    pub volatile: VarStore<'a>,
}

impl<'a> Stores<'a> {
    /// The two stores as the services see them. A non-volatile record under a name that is the
    /// firmware's is removed first: the firmware says those anew on every boot, and a record left
    /// by an earlier one would speak for it.
    pub fn new(mut nv: VarStore<'a>, volatile: VarStore<'a>) -> Self {
        for name in policy::FIRMWARES {
            let mut units = [0u16; 32];
            let mut n = 0;
            for (o, c) in units.iter_mut().zip(name.encode_utf16()) {
                *o = c;
                n += 1;
            }
            nv.remove(&units[..n], &EFI_GLOBAL_VARIABLE);
        }
        Self { nv, volatile }
    }

    /// Volatile variables cannot change once the OS runs. The volatile store refuses runtime
    /// writes by itself (it knows it is volatile); this marks it read-only as well, so the
    /// ExitBootServices moment is visible in the store itself.
    pub fn exit_boot_services(&mut self) {
        self.volatile.set_read_only(true);
    }

    /// The variable, from whichever store holds it.
    pub fn variable(
        &self,
        name: &[u16],
        guid: &Guid,
        phase: Phase,
    ) -> Result<Variable<'_>, Status> {
        self.volatile
            .get(name, guid, phase)
            .or_else(|_| self.nv.get(name, guid, phase))
    }

    /// GetVariable: the variable's attributes and data length, with its data copied into `out`
    /// when it fits. Whether it fit, and whether a missing buffer matters, is the caller's to
    /// answer: the size and attributes come back first (§8.2.1).
    pub fn get(
        &self,
        name: &[u16],
        guid: &Guid,
        out: Option<&mut [u8]>,
        phase: Phase,
    ) -> Result<(u32, usize), Status> {
        let v = self.variable(name, guid, phase)?;
        let len = v.data.len();
        if let Some(dst) = out.and_then(|o| o.get_mut(..len)) {
            dst.copy_from_slice(v.data);
        }
        Ok((v.attributes.bits(), len))
    }

    /// GetNextVariableName: `name` holds the caller's previous name, NUL-terminated, and
    /// receives the next one; the answer is that variable's GUID and its name's size with the
    /// NUL. A name that does not fit is `BufferTooSmall` with the size it needs.
    pub fn next_name(
        &self,
        name: &mut [u16],
        guid: &Guid,
        phase: Phase,
    ) -> Result<(Guid, usize), Status> {
        // The caller's previous name must be terminated within its buffer.
        let Some(n) = name.iter().position(|&c| c == 0) else {
            return Err(Status::InvalidParameter);
        };
        let prev = &name[..n];
        // Volatile variables first, then non-volatile ones.
        let v = if prev.is_empty() {
            self.volatile
                .next_variable_name(&[], guid, phase)
                .or_else(|_| self.nv.next_variable_name(&[], guid, phase))
        } else if self.volatile.get(prev, guid, phase).is_ok() {
            match self.volatile.next_variable_name(prev, guid, phase) {
                Err(Status::NotFound) => self.nv.next_variable_name(&[], guid, phase),
                r => r,
            }
        } else {
            self.nv.next_variable_name(prev, guid, phase)
        }?;
        v.name.copy_with_nul(name)?;
        Ok((v.guid, v.name.size_with_nul()))
    }

    /// SetVariable, with the caller's attribute word: what the name allows ([`policy`]) is decided
    /// before the store is looked at.
    pub fn set(
        &mut self,
        name: &[u16],
        guid: &Guid,
        attributes: u32,
        data: &[u8],
        phase: Phase,
    ) -> Result<(), Status> {
        let request = Request::decode(attributes)?;
        policy::check(name, guid, attributes, data.len())?;
        self.store(name, guid, request, data, phase)
    }

    /// The firmware's own write, which the policy does not hold: the variables it keeps callers
    /// from are the firmware's to publish.
    pub fn set_own(
        &mut self,
        name: &[u16],
        guid: &Guid,
        attributes: u32,
        data: &[u8],
        phase: Phase,
    ) -> Result<(), Status> {
        self.store(name, guid, Request::decode(attributes)?, data, phase)
    }

    fn store(
        &mut self,
        name: &[u16],
        guid: &Guid,
        request: Request,
        data: &[u8],
        phase: Phase,
    ) -> Result<(), Status> {
        let deleting = request.attributes.is_none() || (data.is_empty() && !request.append);
        // A variable lives in one store: a delete goes where it is, and a change of volatility
        // is refused, as the variable's attributes must match.
        let in_volatile = self.volatile.get(name, guid, Phase::BootServices).is_ok();
        let in_nv = self.nv.get(name, guid, Phase::BootServices).is_ok();
        if deleting {
            if in_volatile {
                self.volatile.set(name, guid, request, data, phase)
            } else {
                self.nv.set(name, guid, request, data, phase)
            }
        } else if request.attributes.is_some_and(|a| a.non_volatile) {
            if in_volatile {
                Err(Status::InvalidParameter)
            } else {
                self.nv.set(name, guid, request, data, phase)
            }
        } else if in_nv {
            Err(Status::InvalidParameter)
        } else {
            self.volatile.set(name, guid, request, data, phase)
        }
    }

    /// QueryVariableInfo, for the store `attributes` names.
    pub fn query_info(&self, attributes: u32, phase: Phase) -> Result<VariableInfo, Status> {
        let store = if attributes & EFI_VARIABLE_NON_VOLATILE != 0 {
            &self.nv
        } else {
            &self.volatile
        };
        store.query_info(attributes, phase)
    }
}
