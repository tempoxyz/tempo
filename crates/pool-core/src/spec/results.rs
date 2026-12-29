//! What the operations return, and what that is in the rules: its deep_view(), field by field.

use crate::spec::rules::*;
use vstd::prelude::*;

verus! {

/// A transaction in the pool. Written stored@, it is what the rules call a [PooledTx].
#[derive(Clone, Debug)]
pub struct Stored<T> {
    pub tx: T,
    /// Counts up with each submission.
    pub id: u64,
}

impl<T: PoolTx> View for Stored<T> {
    type V = PooledTx;

    open spec fn view(&self) -> PooledTx {
        PooledTx { tx: self.tx@, id: self.id }
    }
}

pub struct Added<T> {
    pub stored: Stored<T>,
    pub pending: bool,
    /// The one that had its lane and nonce.
    pub replaced: Option<Stored<T>>,
    /// The lane's transactions below the nonce that the state has by now, in nonce order.
    pub mined: Vec<Stored<T>>,
    /// The lane's transactions that went from queued to pending before the eviction, in nonce
    /// order.
    pub promoted: Vec<Stored<T>>,
    pub evicted: Vec<Stored<T>>,
}

pub ghost struct AddedView {
    pub stored: PooledTx,
    pub pending: bool,
    pub replaced: Option<PooledTx>,
    pub mined: Seq<PooledTx>,
    pub promoted: Seq<PooledTx>,
    pub evicted: Seq<PooledTx>,
}

impl<T: PoolTx> DeepView for Added<T> {
    type V = AddedView;

    open spec fn deep_view(&self) -> AddedView {
        AddedView {
            stored: self.stored@,
            pending: self.pending,
            replaced: self.replaced.deep_view(),
            mined: self.mined.deep_view(),
            promoted: self.promoted.deep_view(),
            evicted: self.evicted.deep_view(),
        }
    }
}

/// What a removal did.
#[derive(Debug)]
pub struct Removed<T> {
    /// Those with the given hashes, in that order.
    pub removed: Vec<Stored<T>>,
    /// Those that no longer fit in the pool.
    pub evicted: Vec<Stored<T>>,
}

pub ghost struct RemovedView {
    pub removed: Seq<PooledTx>,
    pub evicted: Seq<PooledTx>,
}

impl<T: PoolTx> DeepView for Removed<T> {
    type V = RemovedView;

    open spec fn deep_view(&self) -> RemovedView {
        RemovedView { removed: self.removed.deep_view(), evicted: self.evicted.deep_view() }
    }
}

/// Change by change, and those of a lane in nonce order.
pub struct Updated<T> {
    pub mined: Vec<Stored<T>>,
    /// The transactions that went from queued to pending with a change, before the eviction.
    pub promoted: Vec<Stored<T>>,
    pub evicted: Vec<Stored<T>>,
}

pub ghost struct UpdatedView {
    pub mined: Seq<PooledTx>,
    pub promoted: Seq<PooledTx>,
    pub evicted: Seq<PooledTx>,
}

impl<T: PoolTx> DeepView for Updated<T> {
    type V = UpdatedView;

    open spec fn deep_view(&self) -> UpdatedView {
        UpdatedView {
            mined: self.mined.deep_view(),
            promoted: self.promoted.deep_view(),
            evicted: self.evicted.deep_view(),
        }
    }
}

// deep_view() goes through every Vec, Option, Result and reference. It ends at these.

impl<T: PoolTx> DeepView for Stored<T> {
    type V = PooledTx;

    open spec fn deep_view(&self) -> PooledTx {
        self@
    }
}

impl DeepView for Reject {
    type V = Reject;

    open spec fn deep_view(&self) -> Reject {
        *self
    }
}

} // verus!
