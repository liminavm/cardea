// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Replacing a table the OS will read, such as the memory attributes table, when announcing the
//! new one runs image code that may replace it again.

/// Where the table is recorded, announced and freed.
pub trait Publisher {
    type Table;

    /// Make `table` the one on record; the one that was.
    fn record(&mut self, table: Option<Self::Table>) -> Option<Self::Table>;

    /// Point the OS at the table on record and signal it, which may call [`replace`] again
    /// before it returns. False, with nothing signalled, when there is no room to name a table
    /// that was not named before.
    fn publish(&mut self) -> bool;

    fn free(&mut self, table: Self::Table);
}

/// Publish `new` in place of the table on record. Whatever publications nest in this one, the
/// table on record is the one published last and the only one not freed.
pub fn replace<P: Publisher>(p: &mut P, new: P::Table) {
    let old = p.record(Some(new));
    if !p.publish()
        && let Some(unnamed) = p.record(None)
    {
        p.free(unnamed);
    }
    if let Some(old) = old {
        p.free(old);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::collections::BTreeSet;

    #[derive(Default)]
    struct Fake {
        record: Option<u32>,
        /// What the configuration table names.
        named: Option<u32>,
        freed: BTreeSet<u32>,
        /// The tables the notification of each publication publishes in turn.
        nested: std::vec::Vec<u32>,
        full: bool,
    }

    impl Publisher for Fake {
        type Table = u32;

        fn record(&mut self, table: Option<u32>) -> Option<u32> {
            core::mem::replace(&mut self.record, table)
        }

        fn publish(&mut self) -> bool {
            if self.full {
                return false;
            }
            self.named = self.record;
            if let Some(next) = self.nested.pop() {
                replace(self, next);
            }
            true
        }

        fn free(&mut self, table: u32) {
            assert_ne!(self.named, Some(table), "the OS still reads table {table}");
            assert!(self.freed.insert(table), "table {table} is freed twice");
        }
    }

    /// The notification of a publication allocates runtime memory, which publishes again.
    #[test]
    fn a_table_replaced_while_it_is_announced_leaves_the_newest_one() {
        let mut f = Fake::default();
        replace(&mut f, 1);
        f.nested = [4, 3].into();
        replace(&mut f, 2);
        assert_eq!((f.named, f.record), (Some(4), Some(4)));
        assert_eq!(f.freed, [1, 2, 3].into());
    }

    #[test]
    fn a_table_that_cannot_be_named_is_freed() {
        let mut f = Fake {
            full: true,
            ..Fake::default()
        };
        replace(&mut f, 1);
        assert_eq!((f.named, f.record), (None, None));
        assert_eq!(f.freed, [1].into());
    }
}
