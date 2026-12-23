//! What the operations return, and what of it the rules define: the view.

use crate::spec::rules::*;
use std::sync::Arc;
use vstd::prelude::*;

verus! {

pub struct Added<T> {
    pub stored: Arc<PooledTx<T>>,
    pub pending: bool,
    /// The one that had its lane and nonce.
    pub replaced: Option<Arc<PooledTx<T>>>,
    /// The lane's transactions below the nonce that the state has by now, in nonce order.
    pub mined: Vec<Arc<PooledTx<T>>>,
    /// The lane's transactions that went from queued to pending before the eviction, in nonce
    /// order.
    pub promoted: Vec<Arc<PooledTx<T>>>,
    pub evicted: Vec<Arc<PooledTx<T>>>,
}

pub ghost struct AddedView<T> {
    pub stored: PooledTx<T>,
    pub pending: bool,
    pub replaced: Option<PooledTx<T>>,
    pub mined: Seq<PooledTx<T>>,
    pub promoted: Seq<PooledTx<T>>,
    pub evicted: Seq<PooledTx<T>>,
}

impl<T> View for Added<T> {
    type V = AddedView<T>;

    open spec fn view(&self) -> AddedView<T> {
        AddedView {
            stored: *self.stored,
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
    pub removed: Vec<Arc<PooledTx<T>>>,
    /// Those that no longer fit in the pool.
    pub evicted: Vec<Arc<PooledTx<T>>>,
}

pub ghost struct RemovedView<T> {
    pub removed: Seq<PooledTx<T>>,
    pub evicted: Seq<PooledTx<T>>,
}

impl<T> View for Removed<T> {
    type V = RemovedView<T>;

    open spec fn view(&self) -> RemovedView<T> {
        RemovedView { removed: self.removed.deep_view(), evicted: self.evicted.deep_view() }
    }
}

/// Change by change, and those of a lane in nonce order.
pub struct Updated<T> {
    pub mined: Vec<Arc<PooledTx<T>>>,
    /// The transactions that went from queued to pending with a change, before the eviction.
    pub promoted: Vec<Arc<PooledTx<T>>>,
    pub evicted: Vec<Arc<PooledTx<T>>>,
}

pub ghost struct UpdatedView<T> {
    pub mined: Seq<PooledTx<T>>,
    pub promoted: Seq<PooledTx<T>>,
    pub evicted: Seq<PooledTx<T>>,
}

impl<T> View for Updated<T> {
    type V = UpdatedView<T>;

    open spec fn view(&self) -> UpdatedView<T> {
        UpdatedView {
            mined: self.mined.deep_view(),
            promoted: self.promoted.deep_view(),
            evicted: self.evicted.deep_view(),
        }
    }
}

pub struct LaneTx<T> {
    /// A copy of the one in stored.tx.key, for the search. Not part of the view: use that one.
    pub nonce: u64,
    pub stored: Arc<PooledTx<T>>,
}

// deep_view() is what is in a Vec, Option, Result, Arc or reference. These are the same inside one.

impl<T> DeepView for PooledTx<T> {
    type V = PooledTx<T>;

    open spec fn deep_view(&self) -> PooledTx<T> {
        *self
    }
}

impl<T> DeepView for LaneTx<T> {
    type V = PooledTx<T>;

    open spec fn deep_view(&self) -> PooledTx<T> {
        *self.stored
    }
}

impl<T> DeepView for Added<T> {
    type V = AddedView<T>;

    open spec fn deep_view(&self) -> AddedView<T> {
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
