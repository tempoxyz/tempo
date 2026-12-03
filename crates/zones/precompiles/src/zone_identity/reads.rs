//! Recording the delegated reads `ZoneIdentity` allows while simulating at an earlier block.

use core::cell::RefCell;

use alloy_primitives::{Address, map::HashSet};

std::thread_local! {
    /// Reads recorded by the [`audit_reads`] call running on this thread.
    static AUDIT: RefCell<Option<HashSet<DelegatedRead>>> = const { RefCell::new(None) };
}

/// The most parties a getter names: a claim receipt's originator, receiver and recovery authority.
pub const MAX_PARTIES: usize = 3;

/// A read of state that `reader` may read only through `ZoneIdentity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DelegatedRead {
    /// `reader` reads state any of `accounts` may read; it stands if `canRead` holds for any.
    Account {
        /// The address reading.
        reader: Address,
        /// The parties a getter names, such as an allowance's owner and spender, padded with the
        /// first; one account repeated for a read of a single account's state.
        accounts: [Address; MAX_PARTIES],
    },
    /// `reader` reads an org's configuration; it stands if `reader` may read any of `orgs`.
    Org {
        /// The address reading.
        reader: Address,
        /// The orgs whose configuration it is: both ends of an edge, or one org twice.
        orgs: [u64; 2],
    },
}

/// Runs `f` allowing and returning every delegated read; its output stands if latest allows them.
pub fn audit_reads<R>(f: impl FnOnce() -> R) -> (R, HashSet<DelegatedRead>) {
    /// Ends the audit even if `f` panics.
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            AUDIT.set(None);
        }
    }

    let previous = AUDIT.replace(Some(HashSet::default()));
    debug_assert!(previous.is_none(), "`audit_reads` calls must not nest");
    let _guard = Guard;
    (f(), AUDIT.take().expect("set until the guard drops"))
}

/// Whether an [`audit_reads`] call is running on this thread.
pub(super) fn auditing() -> bool {
    AUDIT.with_borrow(Option::is_some)
}

/// Whether `read` proceeds: `allowed`, or true while audited, recording it.
pub(super) fn admit(read: DelegatedRead, allowed: bool) -> bool {
    AUDIT.with_borrow_mut(|audit| {
        audit.as_mut().map_or(allowed, |reads| {
            reads.insert(read);
            true
        })
    })
}
