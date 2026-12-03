//! Recording the delegated reads `ZoneIdentity` allows while simulating at an earlier block.

use alloc::vec::Vec;

use alloy_primitives::Address;
#[cfg(feature = "std")]
use {alloy_primitives::map::HashSet, core::cell::RefCell};

#[cfg(feature = "std")]
std::thread_local! {
    /// Reads recorded by the [`audit_reads`] call running on this thread.
    static AUDIT: RefCell<Option<HashSet<DelegatedRead>>> = const { RefCell::new(None) };
}

/// A read of state that `reader` may read only through `ZoneIdentity`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DelegatedRead {
    /// The address reading.
    pub reader: Address,
    /// What it reads; the read stands if `reader` may read any of it.
    pub scope: ReadScope,
}

/// The parties whose state a [`DelegatedRead`] reads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReadScope {
    /// The accounts a getter names, such as an allowance's owner and spender, or the one account
    /// whose state it reads.
    Accounts(Vec<Address>),
    /// The orgs whose configuration it reads: both ends of an edge, or one org.
    Orgs(Vec<u64>),
}

#[cfg(feature = "std")]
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

/// Whether a read proceeds: `allowed`, or true while audited, recording `read()`.
pub(super) fn admit(allowed: bool, read: impl FnOnce() -> DelegatedRead) -> bool {
    #[cfg(feature = "std")]
    let allowed = AUDIT.with_borrow_mut(|audit| {
        audit.as_mut().map_or(allowed, |reads| {
            reads.insert(read());
            true
        })
    });
    #[cfg(not(feature = "std"))]
    let _ = read;
    allowed
}
