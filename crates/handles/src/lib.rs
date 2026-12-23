// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The handle and protocol database (UEFI 2.10 §7.3) and events, timers and task priority levels
//! (§7.1), as state machines the firmware drives: every value an image hands back is checked
//! here, and nothing here calls into an image.
//!
//! Handles, events and protocol-notify registrations are generation-checked keys: a slot index,
//! the slot's generation and the kind of key, packed into a non-null, 8-aligned value, so the
//! firmware can hand one out as an `EFI_HANDLE`, `EFI_EVENT` or registration pointer. A key
//! decodes only as its own kind and resolves only while its slot holds the value it was given
//! out for; a slot is reused under a new generation and retired when its generations run out,
//! so a stale key never names anything again. Interface pointers and notification contexts are
//! the image's, stored and compared, never dereferenced.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::marker::PhantomData;
use core::num::NonZeroUsize;

use cardea_fallible::TryVec;

pub mod db;
pub mod events;

pub use db::{Database, Open, OpenAttributes};
pub use events::{Check, Dispatch, Events};

#[cfg(test)]
mod tests;

const _: () = assert!(usize::BITS == 64, "keys are packed into a 64-bit pointer");

const ALIGN_BITS: u32 = 3;
const TAG_BITS: u32 = 2;
const SLOT_BITS: u32 = 24;
const GENERATION_BITS: u32 = usize::BITS - ALIGN_BITS - TAG_BITS - SLOT_BITS;
/// Slots per table; slot numbers are stored plus one, so that a key is never zero.
const MAX_SLOTS: usize = (1 << SLOT_BITS) - 1;
const MAX_GENERATION: usize = (1 << GENERATION_BITS) - 1;

/// Where a key points: its slot, and the generation of that slot it was given out under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Id {
    slot: usize,
    generation: usize,
}

fn encode(tag: usize, id: Id) -> NonZeroUsize {
    let v = (((id.generation << SLOT_BITS) | (id.slot + 1)) << TAG_BITS | tag) << ALIGN_BITS;
    NonZeroUsize::new(v).expect("a slot is stored plus one, so a key is never zero")
}

fn decode(tag: usize, raw: usize) -> Option<Id> {
    if raw & ((1 << ALIGN_BITS) - 1) != 0 {
        return None;
    }
    let v = raw >> ALIGN_BITS;
    if v & ((1 << TAG_BITS) - 1) != tag {
        return None;
    }
    let v = v >> TAG_BITS;
    let slot = v & MAX_SLOTS;
    if slot == 0 {
        return None;
    }
    Some(Id {
        slot: slot - 1,
        generation: v >> SLOT_BITS,
    })
}

/// A key into one kind of table.
pub trait Key: Copy + Eq {
    #[doc(hidden)]
    const TAG: usize;
    #[doc(hidden)]
    fn from_nonzero(raw: NonZeroUsize) -> Self;
    /// The value handed to the image.
    fn raw(self) -> usize;

    /// The key `raw` is, if it is shaped as one of this kind. Whether it names anything is the
    /// table's to say.
    fn from_raw(raw: usize) -> Option<Self> {
        decode(Self::TAG, raw)?;
        Some(Self::from_nonzero(NonZeroUsize::new(raw)?))
    }
}

fn id<K: Key>(k: K) -> Id {
    decode(K::TAG, k.raw()).expect("a key is only made from a valid encoding")
}

macro_rules! key {
    ($(#[$doc:meta])* $name:ident, $tag:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(NonZeroUsize);

        impl Key for $name {
            const TAG: usize = $tag;
            fn from_nonzero(raw: NonZeroUsize) -> Self {
                Self(raw)
            }
            fn raw(self) -> usize {
                self.0.get()
            }
        }
    };
}

key!(
    /// An `EFI_HANDLE`.
    Handle,
    1
);
key!(
    /// An `EFI_EVENT`.
    Event,
    2
);
key!(
    /// A RegisterProtocolNotify registration.
    Registration,
    3
);

/// The heap could not grow a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfResources;

/// Grow a vector by one, answering `OutOfResources` rather than aborting when the heap is
/// exhausted (an image can drain it with AllocatePages, legitimately).
pub fn push<T>(v: &mut Vec<T>, x: T) -> Result<(), OutOfResources> {
    v.try_push(x).map_err(|_| OutOfResources)
}

struct Slot<T> {
    generation: usize,
    value: Option<T>,
}

/// A table of values addressed by generation-checked keys, which also remembers the order the
/// live values were inserted in.
pub struct Slots<K, T> {
    slots: Vec<Slot<T>>,
    /// Empty slots that may be reused; capacity for every slot is reserved when a slot is made,
    /// so removing never allocates.
    free: Vec<usize>,
    /// The live keys, oldest first.
    order: Vec<K>,
    _key: PhantomData<K>,
}

impl<K: Key, T> Default for Slots<K, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Key, T> Slots<K, T> {
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
            order: Vec::new(),
            _key: PhantomData,
        }
    }

    /// Store `value` under a key never handed out before.
    pub fn insert(&mut self, value: T) -> Result<K, OutOfResources> {
        self.order.try_reserve(1).map_err(|_| OutOfResources)?;
        let slot = match self.free.pop() {
            Some(s) => s,
            None => {
                if self.slots.len() >= MAX_SLOTS {
                    return Err(OutOfResources);
                }
                self.slots.try_reserve(1).map_err(|_| OutOfResources)?;
                let want = self.slots.len() + 1;
                self.free
                    .try_reserve(want - self.free.len())
                    .map_err(|_| OutOfResources)?;
                self.slots
                    .try_push(Slot {
                        generation: 0,
                        value: None,
                    })
                    .map_err(|_| OutOfResources)?;
                want - 1
            }
        };
        let s = &mut self.slots[slot];
        s.value = Some(value);
        let key = K::from_nonzero(encode(
            K::TAG,
            Id {
                slot,
                generation: s.generation,
            },
        ));
        // Reserved above.
        let _ = self.order.try_push(key);
        Ok(key)
    }

    fn slot(&self, k: K) -> Option<&Slot<T>> {
        let id = id(k);
        self.slots
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
    }

    pub fn get(&self, k: K) -> Option<&T> {
        self.slot(k)?.value.as_ref()
    }

    pub fn get_mut(&mut self, k: K) -> Option<&mut T> {
        let id = id(k);
        self.slots
            .get_mut(id.slot)
            .filter(|s| s.generation == id.generation)?
            .value
            .as_mut()
    }

    pub fn contains(&self, k: K) -> bool {
        self.get(k).is_some()
    }

    /// Take the value out; its key never resolves again.
    pub fn remove(&mut self, k: K) -> Option<T> {
        let id = id(k);
        let s = self
            .slots
            .get_mut(id.slot)
            .filter(|s| s.generation == id.generation)?;
        let value = s.value.take()?;
        self.order.retain(|o| *o != k);
        // A slot whose generations ran out is retired rather than handed out again.
        if s.generation < MAX_GENERATION {
            s.generation += 1;
            // Capacity for every slot was reserved when it was made.
            let _ = self.free.try_push(id.slot);
        }
        Some(value)
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// The live keys, oldest first.
    pub fn keys(&self) -> impl Iterator<Item = K> + '_ {
        self.order.iter().copied()
    }

    /// The live values, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = (K, &T)> + '_ {
        self.order
            .iter()
            .filter_map(|&k| self.get(k).map(|v| (k, v)))
    }

    /// Visit the live values, oldest first.
    pub fn for_each_mut(&mut self, mut f: impl FnMut(K, &mut T)) {
        for i in 0..self.order.len() {
            let k = self.order[i];
            let slot = id(k).slot;
            if let Some(v) = self.slots[slot].value.as_mut() {
                f(k, v);
            }
        }
    }

    /// Remove every value `keep` refuses, visiting the live values oldest first. Never
    /// allocates, as [`Slots::remove`] never does.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let mut at = 0;
        while let Some(&k) = self.order.get(at) {
            let refused = self.get(k).is_some_and(|v| !keep(v));
            // Removing `k` takes it out of `order`, so the next key is at `at` now.
            if !(refused && self.remove(k).is_some()) {
                at += 1;
            }
        }
    }

    #[cfg(test)]
    fn exhaust_generation(&mut self, k: K) {
        self.slots[id(k).slot].generation = MAX_GENERATION;
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A key decodes to where it was made, and never as another kind.
    #[kani::proof]
    fn a_key_decodes_only_as_its_own_kind() {
        let slot: usize = kani::any();
        let generation: usize = kani::any();
        kani::assume(slot < MAX_SLOTS && generation <= MAX_GENERATION);
        let id = Id { slot, generation };
        let raw = encode(Handle::TAG, id).get();
        assert!(raw % 8 == 0);
        assert_eq!(decode(Handle::TAG, raw), Some(id));
        assert_eq!(decode(Event::TAG, raw), None);
        assert_eq!(decode(Registration::TAG, raw), None);
    }

    /// Any value either is no key, or re-encodes to itself.
    #[kani::proof]
    fn a_decoded_value_is_the_key_it_came_from() {
        let raw: usize = kani::any();
        if let Some(id) = decode(Event::TAG, raw) {
            assert_eq!(encode(Event::TAG, id).get(), raw);
        }
    }
}
