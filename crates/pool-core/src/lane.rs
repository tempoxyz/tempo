//! One lane: its transactions in nonce order, the pending ones first.

use crate::spec::*;
use std::sync::Arc;
use vstd::prelude::*;

verus! {

pub struct LaneTx<SequenceId, Address, T> {
    pub nonce: u64,
    pub stored: Arc<Stored<SequenceId, Address, T>>,
}

pub struct Lane<SequenceId, Address, T> {
    /// The next nonce to execute.
    pub nonce: u64,
    /// How many of the transactions are pending.
    pub pending: usize,
    pub txs: Vec<LaneTx<SequenceId, Address, T>>,
}

pub open spec fn is_sorted<SequenceId, Address, T>(txs: Seq<LaneTx<SequenceId, Address, T>>) -> bool {
    forall|i: int, j: int| 0 <= i < j < txs.len() ==> (#[trigger] txs[i]).nonce < (#[trigger] txs[j]).nonce
}

pub open spec fn has_nonce<SequenceId, Address, T>(txs: Seq<LaneTx<SequenceId, Address, T>>, nonce: u64) -> bool {
    exists|i: int| 0 <= i < txs.len() && (#[trigger] txs[i]).nonce == nonce
}

/// No nonce is missing between the lane's next one and this transaction.
pub open spec fn is_reached<SequenceId, Address, T>(txs: Seq<LaneTx<SequenceId, Address, T>>, next: u64, i: int) -> bool {
    forall|n: u64| next <= n <= txs[i].nonce ==> #[trigger] has_nonce(txs, n)
}

impl<SequenceId, Address, T> Lane<SequenceId, Address, T> {
    pub open spec fn wf(self) -> bool {
        &&& is_sorted(self.txs@)
        &&& self.pending <= self.txs.len()
        &&& forall|i: int| 0 <= i < self.txs.len() ==> (#[trigger] is_reached(self.txs@, self.nonce, i)
            <==> i < self.pending)
    }

    /// The first transaction with at least this nonce, and whether it has exactly this one.
    pub fn find(&self, nonce: u64) -> (found: (usize, bool))
        requires
            is_sorted(self.txs@),
        ensures
            found.0 <= self.txs.len(),
            forall|i: int| 0 <= i < found.0 ==> (#[trigger] self.txs@[i]).nonce < nonce,
            forall|i: int| found.0 <= i < self.txs.len() ==> (#[trigger] self.txs@[i]).nonce >= nonce,
            found.1 <==> found.0 < self.txs.len() && self.txs@[found.0 as int].nonce == nonce,
            found.1 <==> has_nonce(self.txs@, nonce),
    {
        let mut low = 0;
        let mut high = self.txs.len();
        while low < high
            invariant
                low <= high <= self.txs.len(),
                is_sorted(self.txs@),
                forall|i: int| 0 <= i < low ==> (#[trigger] self.txs@[i]).nonce < nonce,
                forall|i: int| high <= i < self.txs.len() ==> (#[trigger] self.txs@[i]).nonce >= nonce,
            decreases high - low,
        {
            let middle = low + (high - low) / 2;
            if self.txs[middle].nonce < nonce {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        (low, low < self.txs.len() && self.txs[low].nonce == nonce)
    }

    /// Counts the pending transactions, of which there are at least `from`.
    pub fn count_pending(&self, from: usize) -> (pending: usize)
        requires
            is_sorted(self.txs@),
            from <= self.txs.len(),
            forall|i: int| 0 <= i < from ==> #[trigger] is_reached(self.txs@, self.nonce, i),
        ensures
            from <= pending <= self.txs.len(),
            forall|i: int| 0 <= i < self.txs.len() ==> (#[trigger] is_reached(self.txs@, self.nonce, i) <==> i
                < pending),
    {
        let mut pending = from;
        while pending < self.txs.len()
            invariant
                from <= pending <= self.txs.len(),
                is_sorted(self.txs@),
                forall|i: int| 0 <= i < pending ==> #[trigger] is_reached(self.txs@, self.nonce, i),
            ensures
                pending < self.txs.len() ==> !is_reached(self.txs@, self.nonce, pending as int),
            decreases self.txs.len() - pending,
        {
            let nonce = self.txs[pending].nonce;
            if nonce > self.nonce && (pending == 0 || self.txs[pending - 1].nonce != nonce - 1) {
                proof {
                    let missing = if pending == 0 || self.txs@[pending - 1].nonce < self.nonce {
                        self.nonce
                    } else {
                        (self.txs@[pending - 1].nonce + 1) as u64
                    };
                    assert(!has_nonce(self.txs@, missing)) by {
                        assert forall|i: int| 0 <= i < self.txs.len() implies (#[trigger] self.txs@[i]).nonce != missing by {
                            if i < pending - 1 {
                                assert(self.txs@[i].nonce < self.txs@[pending - 1].nonce);
                            } else if i > pending {
                                assert(self.txs@[pending as int].nonce < self.txs@[i].nonce);
                            }
                        }
                    }
                }
                break ;
            }
            proof {
                assert(has_nonce(self.txs@, self.txs@[pending as int].nonce));
                if pending > 0 {
                    assert(is_reached(self.txs@, self.nonce, pending - 1));
                }
            }
            pending = pending + 1;
        }
        proof {
            if pending < self.txs.len() {
                assert forall|i: int| pending <= i < self.txs.len() implies !#[trigger] is_reached(
                    self.txs@,
                    self.nonce,
                    i,
                ) by {
                    assert(self.txs@[pending as int].nonce <= self.txs@[i].nonce);
                }
            }
        }
        pending
    }
}

} // verus!
