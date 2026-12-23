// SPDX-License-Identifier: MIT

//! The memory map driven by a hostile caller: any sequence of AllocatePages, FreePages, adds
//! and retypes, with any arguments, must return and leave the map sorted, disjoint and
//! page-aligned (`MemoryMap::invariant`), and an allocation that succeeds must be what was
//! asked for.

#![no_main]

use arbitrary::Arbitrary;
use cardea_memmap::{Alloc, Error, MemoryMap, Origin, PAGE};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Who {
    Free,
    Firmware,
    Platform,
    Image,
}

impl From<Who> for Origin {
    fn from(w: Who) -> Origin {
        match w {
            Who::Free => Origin::Free,
            Who::Firmware => Origin::Firmware,
            Who::Platform => Origin::Platform,
            Who::Image => Origin::Image,
        }
    }
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum How {
    Any,
    MaxAddress(u64),
    Address(u64),
}

impl From<How> for Alloc {
    fn from(h: How) -> Alloc {
        match h {
            How::Any => Alloc::Any,
            How::MaxAddress(a) => Alloc::MaxAddress(a),
            How::Address(a) => Alloc::Address(a),
        }
    }
}

#[derive(Arbitrary, Debug)]
enum Op {
    Add {
        start: u64,
        pages: u64,
        kind: u32,
        attrs: u64,
    },
    Allocate {
        how: How,
        kind: u32,
        pages: u64,
        who: Who,
    },
    Aligned {
        kind: u32,
        pages: u64,
        align: u64,
        who: Who,
    },
    Lowest {
        kind: u32,
        pages: u64,
    },
    Free {
        start: u64,
        pages: u64,
        who: Who,
    },
    Retype {
        start: u64,
        pages: u64,
        from: u32,
        to: u32,
        who: Who,
    },
}

fuzz_target!(|ops: Vec<Op>| {
    let mut m: MemoryMap<8> = MemoryMap::new();
    for op in ops {
        let key = m.key;
        let changed = match op {
            Op::Add {
                start,
                pages,
                kind,
                attrs,
            } => m.add(start, pages, kind, attrs).is_ok() && pages != 0,
            Op::Allocate {
                how,
                kind,
                pages,
                who,
            } => match m.allocate(how.into(), kind, pages, who.into()) {
                Ok(a) => {
                    assert_eq!(a % PAGE, 0);
                    assert_eq!(m.kind_of(a), Some(kind));
                    if let How::Address(want) = how {
                        assert_eq!(a, want);
                    }
                    if let How::MaxAddress(max) = how {
                        assert!(a + pages * PAGE - 1 <= max);
                    }
                    true
                }
                Err(Error::InvalidParameter) => {
                    assert!(pages == 0 || kind == 7 || matches!(who, Who::Free));
                    false
                }
                Err(_) => false,
            },
            Op::Aligned {
                kind,
                pages,
                align,
                who,
            } => match m.allocate_aligned(kind, pages, align, who.into()) {
                Ok(a) => {
                    assert_eq!(a % align, 0);
                    assert_eq!(m.kind_of(a), Some(kind));
                    true
                }
                Err(_) => false,
            },
            Op::Lowest { kind, pages } => m.allocate_lowest(kind, pages).is_ok(),
            Op::Free { start, pages, who } => match m.begin_free(start, pages, who.into()) {
                Ok(f) => {
                    assert!(m.invariant());
                    assert!(f.start() == start && f.pages() >= pages);
                    m.end_free(f).expect("a free that began ends");
                    assert_eq!(m.kind_of(start), Some(7));
                    true
                }
                Err(_) => false,
            },
            Op::Retype {
                start,
                pages,
                from,
                to,
                who,
            } => m.retype(start, pages, from, to, who.into()).is_ok() && from != to,
        };
        assert!(m.invariant(), "{op:?} broke the map: {:?}", m.regions());
        // Every change moves the key; an unchanged map keeps it, except a retype to the same
        // type and owner, which is a no-op that answers Ok.
        if changed {
            assert_ne!(m.key, key, "{op:?} changed the map without moving the key");
        }
    }
});
