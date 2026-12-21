//! A worked example: a validator proved to meet the footprint rule, and a verified use of
//! the pool.

#[cfg(verus_keep_ghost)]
use crate::{pool::Pool, state::MapState};
use crate::{recorder::Recorder, spec::*};
use vstd::prelude::*;

verus! {

/// Example transaction: a nonce check, a fee-balance check, and "any of these pools has
/// enough liquidity", the shape of the fee AMM check.
pub struct FeeTx {
    pub nonce_key: Key,
    pub nonce: Val,
    pub bal_key: Key,
    pub fee: Val,
    pub liq_keys: Vec<Key>,
    pub need: Val,
}

pub struct FeeValidator;

impl Validity for FeeValidator {
    type Tx = FeeTx;

    open spec fn valid(&self, tx: &FeeTx, s: State) -> bool {
        &&& lookup(s, tx.nonce_key) == tx.nonce
        &&& lookup(s, tx.bal_key) >= tx.fee
        &&& exists|i: int| 0 <= i < tx.liq_keys@.len() && lookup(s, #[trigger] tx.liq_keys@[i]) >= tx.need
    }
}

impl Validator for FeeValidator {

    /// Stops at the first failing check and at the first pool with enough liquidity. Verus
    /// proves the footprint rule for every exit.
    fn validate<S: StateReader>(&self, tx: &FeeTx, rec: &mut Recorder<'_, S>) -> (ok: bool) {
        let ghost s = rec.state();
        let n = rec.read(tx.nonce_key);
        if n != tx.nonce {
            assert forall|s2: State| #[trigger] holds(rec.log(), s2) implies !self.valid(tx, s2) by {
                assert(rec.log()[0].ok(s2));
            }
            return false;
        }
        let funded = rec.at_least(tx.bal_key, tx.fee);
        if !funded {
            assert forall|s2: State| #[trigger] holds(rec.log(), s2) implies !self.valid(tx, s2) by {
                assert(rec.log()[1].ok(s2));
            }
            return false;
        }
        let mut i: usize = 0;
        while i < tx.liq_keys.len()
            invariant
                0 <= i <= tx.liq_keys.len(),
                rec.wf(),
                rec.state() == s,
                s == old(rec).state(),
                lookup(s, tx.nonce_key) == tx.nonce,
                lookup(s, tx.bal_key) >= tx.fee,
                rec.log().len() == 2 + i,
                rec.log()[0] == (Read::Eq { key: tx.nonce_key, val: tx.nonce }),
                rec.log()[1] == (Read::AtLeast { key: tx.bal_key, bound: tx.fee, res: true }),
                forall|j: int|
                    0 <= j < i ==> #[trigger] rec.log()[2 + j] == (Read::AtLeast {
                        key: tx.liq_keys@[j],
                        bound: tx.need,
                        res: false,
                    }),
                forall|j: int| 0 <= j < i ==> lookup(s, #[trigger] tx.liq_keys@[j]) < tx.need,
            decreases tx.liq_keys.len() - i,
        {
            let hit = rec.at_least(tx.liq_keys[i], tx.need);
            if hit {
                assert(lookup(s, tx.liq_keys@[i as int]) >= tx.need);
                assert forall|s2: State| #[trigger] holds(rec.log(), s2) implies self.valid(tx, s2) by {
                    assert(rec.log()[0].ok(s2));
                    assert(rec.log()[1].ok(s2));
                    assert(rec.log()[2 + i].ok(s2));
                    assert(lookup(s2, tx.liq_keys@[i as int]) >= tx.need);
                }
                return true;
            }
            i += 1;
        }
        assert forall|s2: State| #[trigger] holds(rec.log(), s2) implies !self.valid(tx, s2) by {
            assert forall|j: int| 0 <= j < tx.liq_keys@.len() implies lookup(
                s2,
                #[trigger] tx.liq_keys@[j],
            ) < tx.need by {
                assert(rec.log()[2 + j].ok(s2));
            }
        }
        false
    }
}

#[cfg(verus_keep_ghost)]
/// Verified end-to-end use of the public API. Shows the preconditions can be met together
/// and that the contracts are strong enough to predict the pool's contents.
fn demo()
{
    let mut st = MapState::new();
    st.set(1, 5);  // nonce slot
    st.set(2, 100);  // fee balance
    st.set(10, 0);  // pool A: empty
    st.set(11, 50);  // pool B: liquid
    let mut pool = Pool::new(FeeValidator, &st);

    let mut liq = Vec::new();
    liq.push(10);
    liq.push(11);
    let tx = FeeTx { nonce_key: 1, nonce: 5, bal_key: 2, fee: 30, liq_keys: liq, need: 40 };
    assert(lookup(st.snapshot(), tx.liq_keys@[1]) >= tx.need);
    let added = pool.add(7, tx, &st);
    assert(added);
    assert(pool@.contains_key(7));

    // Drain pool B. The transaction relied on it, so it must go.
    let ghost s0 = st.snapshot();
    st.set(11, 0);
    let mut changed = Vec::new();
    changed.push(11);
    assert forall|k: Key| lookup(st.snapshot(), k) != lookup(s0, k) implies changed@.contains(k) by {
        assert(k == 11);
        assert(changed@[0] == 11);
    }
    let ghost before = pool@;
    let _ = pool.on_block(&changed, &st);
    assert(!FeeValidator.valid(&before[7], st.snapshot()));
    assert(!pool@.contains_key(7));
}

} // verus!
