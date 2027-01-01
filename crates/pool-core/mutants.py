"""Injects one bug at a time and checks that Verus rejects it. Works on copies of the crate.

Usage: python3 mutants.py
"""
import concurrent.futures, os, pathlib, queue, re, shutil, subprocess, sys, tempfile

M = [
 ("add keeps an outdated lane nonce", "Some(known) if known > state_nonce => known,", "Some(known) => known,"),
 ("an authority can go one over its limit", "self.authority_len(authority) > self.limits.max_txs_per_authority,", "self.authority_len(authority) > self.limits.max_txs_per_authority + 1,"),
 ("add accepts an underpriced replacement", "            if self.is_underpriced(tx, replaced) {", "            if !self.is_underpriced(tx, replaced) {"),
 ("an authority can't use its last slot", "self.authority_len(authority) > self.limits.max_txs_per_authority,", "self.authority_len(authority) >= self.limits.max_txs_per_authority,"),
 ("a full authority evicts a transaction that doesn't name it", "self.pending.lowest_of(authority, self.base_fee)", "self.pending.lowest(Ghost(self.base_fee))"),
 ("a full authority evicts a pending transaction before a queued one", "self.queued.lowest_of(authority, self.base_fee)", "None"),
 ("transactions are missing from the index of their authorities", "        let most = self.authorities.insert(fees, &ranked.stored.tx.facts.authorities, base_fee);", "        let most = 1usize;"),
 ("removed transactions stay in the index of their authorities", "        self.authorities.remove(fees, &ranked.stored.tx.facts.authorities);\n", ""),
 ("a second transaction of an authority replaces the first in the index", "        few.0.push(one);\n", "        few.0.push(other);\n"),
 ("a full authority evicts its highest ranked transaction", "            if other < rank {", "            if rank < other {"),
 ("a full authority evicts its newest transaction, not its lowest ranked", "        self.0[lowest]\n", "        self.0[self.0.len() - 1]\n"),
 ("a removal takes out an authority's last transaction instead", "        self.0.swap_remove(i);", "        self.0.pop();"),
 ("an authority that gets a tree loses the transactions it had", "Many::new(&few.0, base_fee)", "Many::new(&Vec::new(), base_fee)"),
 ("a base fee change leaves the ranks of an authority stale", "            return Many::new(&self.tree.list(), base_fee).lowest_sorted();\n", ""),
 ("an authority's tree has ranks at two base fees", "            *self = Many::new(&self.tree.list(), base_fee);\n", ""),
 ("an authority's ranks ignore how far the base fee can rise before it cuts a tip", "        let until = max_fee - tip as u128;", "        let until = max_fee;"),
 ("a transaction that would be evicted is accepted", "                if victim.id == keep.id {", "                if false {"),
 ("a rejected transaction stays in the pool", "            self.undo_with_outdated(added, known, state_nonce, evicted, Ghost(*old(self)), Ghost(admitted));\n", ""),
 ("a rejected replacement leaves the replaced transaction out", "            evicted.txs.push(replaced);\n            evicted.nonces.push(next);\n", ""),
 ("a rejected transaction leaves the lane's nonce changed", "                    self.set_next(l, known);", ""),
 ("a rejected transaction uses up an id", "        self.set_next_id(added.stored.id);", ""),
 ("a replacement keeps the replaced transaction's authorities", "            self.index.remove(old);\n", ""),
 ("submission ids repeat", "        self.set_next_id(id + 1);", "        self.set_next_id(id);"),
 ("pending ignores a gap at the start of the lane", "(pending == 0 || self.txs[pending - 1].nonce != nonce - 1) {", "(pending > 0 && self.txs[pending - 1].nonce != nonce - 1) {"),
 ("a lowered lane nonce leaves transactions pending", "if raised { before } else { 0 }", "before"),
 ("a nonce update removes the transaction at the new nonce", "    while lane.txs.len() > 0 && lane.txs[0].nonce < nonce", "    while lane.txs.len() > 0 && lane.txs[0].nonce <= nonce"),
 ("a nonce update leaves the transactions in the index", "        index.remove(&gone.stored);\n", ""),
 ("eviction takes the lowest ranked transaction from the middle of a lane", "        self.last_pending(lowest)\n", "        lowest\n"),
 ("eviction stops one transaction over the limit", "self.subpool_len(pending) > limit.max_txs || self.subpool_size(pending) > limit.max_size as u128", "self.subpool_len(pending) > limit.max_txs + 1 || self.subpool_size(pending) > limit.max_size as u128"),
 ("eviction ignores the size limit", " || self.subpool_size(pending) > limit.max_size as u128", ""),
 ("eviction doesn't report what it evicted", "        evicted.txs.push(gone);", ""),
 ("add enforces the pending limit before the queued one", "if i == 5 {\n                Limit::Pending\n            } else if i == 4 {\n                Limit::Queued", "if i == 5 {\n                Limit::Queued\n            } else if i == 4 {\n                Limit::Pending"),
 ("equal tips evict the oldest first", "    (tip, u64::MAX - id)", "    (tip, id)"),
 ("the tip ignores the base fee", "        let left = max_fee - base_fee as u128;", "        let left = max_fee;"),
 ("a base fee change leaves queued ranks stale", "            self.queued.set_base_fee(Ghost(self.base_fee), base_fee);", ""),
 ("a transaction below the known nonce leaves the lane there", "                    self.set_next(lane, state_nonce);", ""),
 ("the transaction that became next is not noted as ready", "        pending.mark(&lane.txs[index].stored, true, base_fee);", ""),
 ("the transaction that was next stays noted as ready", "        pending.mark(&lane.txs[index].stored, false, base_fee);", ""),
 ("the builder gets transactions that can't pay", "            let Some(tip) = rank.0 else {", "            let tip = rank.0.unwrap_or(0);\n            if false {"),
 ("the builder prefers unlocked transactions of the same tip", "tip > last.tip || tip == last.tip && place.1 < last.id", "tip >= last.tip"),
 ("the builder takes a transaction before its turn", "                if !ready || overridden {", "                if overridden {"),
 ("the builder takes a replaced transaction", "                if !ready || overridden {", "                if !ready {"),
 ("the builder forgets a transaction that isn't ready", "                        turn.waiting.insert(nonce, Some(listed.stored));", ""),
 ("the builder doesn't unlock the next nonce", "            self.unlock(&turn, nonce + 1);", ""),
 ("a skipped lane keeps its unlocked transaction", "            self.lock(&turn);\n        }\n        self.lanes.insert(l, Turn", "        }\n        self.lanes.insert(l, Turn"),
 ("the builder takes a late transaction out of order", "            if place.is_some() && !(nonce == at && late) {", "            if place.is_some() {"),
 ("a late replacement leaves the replaced transaction", "                turn.waiting.insert(nonce, None);", ""),
 ("a replacement that raises only one fee is accepted", "self.bumped(replaced.facts.max_fee) || tx.facts.max_priority_fee", "self.bumped(replaced.facts.max_fee) && tx.facts.max_priority_fee"),
 ("the price bump is rounded down", "        raised / 100 + if raised % 100 == 0 { 0 } else { 1 }", "        raised / 100"),
 ("add accepts a transaction the pool has", "        if self.index.get(&tx.facts.hash).is_some() {\n", "        if false {\n"),
 ("a second expiring nonce transaction with the same slot is accepted", "                if self.index.get_expiring(&slot).is_some() {", "                if false {"),
 ("the last limit is ignored", "        for i in 0..6usize", "        for i in 0..5usize"),
 ("a removed transaction is still found by hash", "    {\n        self.by_hash.remove(&stored.tx.facts.hash);\n        if", "    {\n        if"),
 ("an update leaves the executed expiring nonce transaction in the pool", "if let Some(stored) = self.remove_expiring(slot) {", "if let Some(stored) = None::<Stored<T>> {"),
 ("a slot that is back to zero executes its expiring nonce transaction", "            if nonce != 0 {\n                proof {", "            if true {\n                proof {"),
 ("an executed expiring nonce transaction is still found by hash", "    {\n        self.by_hash.remove(&stored.tx.facts.hash);\n        self.txs", "    {\n        self.txs"),
 ("an update doesn't report the expiring nonce transaction it removed", "                    mined.push(stored);\n", ""),
 ("an update or a removal leaves too many pending transactions", "        self.enforce(&Limit::Pending, None, &mut evicted, Ghost(start));\n", ""),
 ("the builder takes a replaced expiring nonce transaction", "                if self.added.contains_key(&id) {", "                if false {"),
 ("a late expiring nonce replacement leaves the replaced transaction", "                    self.unlocked.remove(&replaced);", ""),
 ("a removal forgets the other transactions of an authority", "                if many.len() == 1 {", "                if many.len() <= 2 {"),
 ("a full authority evicts a transaction that is gone", "            if !is_in(&self.gone, key) {\n                proof {", "            if true {\n                proof {"),
 ("an update or a removal leaves too many queued transactions", "        self.enforce(&Limit::Queued, None, &mut evicted, Ghost(start));\n", ""),
 ("a removal skips the first hash", "        let ghost start = self@;\n        let mut i = 0;\n        proof {\n            reveal_with_fuel(Seq::fold_left, 1);\n            assert(contents(removed@)", "        let ghost start = self@;\n        let mut i = 1;\n        proof {\n            reveal_with_fuel(Seq::fold_left, 1);\n            assert(contents(removed@)"),
 ("evicted transactions are listed in another order", "        evicted.txs.push(gone);", "        evicted.txs.insert(0, gone);"),
 ("removed transactions are listed in another order", "                    removed.push(stored);\n", "                    removed.insert(0, stored);\n"),
 ("executed transactions are listed in another order", "                    mined.push(stored);\n", "                    mined.insert(0, stored);\n"),
 ("the listed transactions are in another order", "Some((_, ranked)) => txs.push(&ranked.stored),", "Some((_, ranked)) => txs.insert(0, &ranked.stored),"),
 ("a removal doesn't report what it removed", "                    removed.push(stored);\n", ""),
 ("moving a lane's transactions takes along the others of their authority", "    if to.is_none() && from.len() == end - start {", "    if to.is_none() {"),
 ("moving a lane's transactions forgets those their authority has there", "let to_group = to.groups.remove(&authority);", "let to_group = None::<Group>;"),
 ("moving a lane's transactions only looks at the first one's authorities", "is_same(&txs[start + end].stored.tx.facts.authorities, authorities)", "true"),
 ("the shortcut for an authority's limit ignores its queued transactions", "most <= max && self.queued.count(authority, Ghost(self.base_fee)) <= max - most", "most <= max"),
 ("a removal takes out the lowest ranked transaction instead", "            Some((first, _)) => first.0 == rank.0 && first.1 == rank.1,", "            Some((first, _)) => first.0 == rank.0 || first.1 == rank.1,"),
 ("an evicted transaction's lane nonce is forgotten", "        if nonce == 0 && self.rest.len() == 0 && self.zeros < usize::MAX {", "        if self.rest.len() == 0 && self.zeros < usize::MAX {"),
 ("a base fee change keeps the old ranks", "            all[i].0 = Fees::new(&all[i].1.stored).rank(base_fee);", ""),
 ("the builder gets the order of another base fee", "        sort_by_rank(&mut payable);\n", ""),
 ("the builder gets transactions that can't pay another base fee", "            if rank.0.is_some() {", "            if true {"),
 ("a block's change of a lane nonce is taken for an expiring nonce", "while end < changes.len() && !self.lanes.contains_key(&changes[end].id)", "while end < changes.len()"),
 ("the expiring nonce transactions of a block stay pending", "            self.pending.remove_all(&gone, self.base_fee);\n", ""),
 ("the expiring nonce transactions of a block are still found by hash", "            self.index.forget(&gone);\n", ""),
 ("the expiring nonce transactions of a block stay in the index of their authorities", "        self.authorities.remove_all(&listed);\n", ""),
 ("the expiring nonce transactions of a block stay in the order", "        self.unlink_all(ranks, Ghost(base_fee));\n", ""),
 ("a slot that is back to zero executes its transaction with the others of a block", "                if change.nonce != 0 {\n                    if let Some(stored) = self.index.take_expiring", "                if true {\n                    if let Some(stored) = self.index.take_expiring"),
 ("an update doesn't report the expiring nonce transactions of a block", "        mined.append(&mut gone);\n", ""),
 ("the expiring nonce transactions of a block are listed in another order", "                        gone.push(stored);\n", "                        gone.insert(0, stored);\n"),
 ("an update skips the change after the expiring nonces", "            i = self.mine_expiring(&changes, i, &mut mined, Ghost(start), Ghost(promoted@));\n            if i == changes.len() {", "            i = self.mine_expiring(&changes, i, &mut mined, Ghost(start), Ghost(promoted@));\n            if i + 1 >= changes.len() {"),
 # these must fail too, or the contracts would be provable from a contradiction
 ("a transaction leaves those below its lane's new nonce in the pool", "                        self.drop_outdated(lane, nonce, state_nonce, &mut added, Ghost(before), Ghost(mid));\n", ""),
 ("a rejected transaction leaves out those it outdated", "        evicted.txs.append(&mut added.mined);\n", ""),
 ("outdated transactions are reported as promoted", "added.promoted.split_off(count)", "added.promoted.split_off(0)"),
 ("VACUITY: assert(false) at the end of add", "        }\n        Ok(added)", "        }\n        assert(false);\n        Ok(added)"),
 ("VACUITY: assert(false) at the end of set_nonce", "        NonceUpdate { mined, promoted }", "        assert(false);\n        NonceUpdate { mined, promoted }"),
 ("VACUITY: assert(false) after a rejected transaction is undone", "        self.set_next_id(added.stored.id);\n        assert(self@ == before);", "        self.set_next_id(added.stored.id);\n        assert(false);"),
 ("VACUITY: assert(false) after adding an expiring nonce transaction", "        Added { stored, pending: true,", "        assert(false);\n        Added { stored, pending: true,"),
 ("VACUITY: assert(false) at the end of update", "        Updated { mined, promoted, evicted }", "        assert(false);\n        Updated { mined, promoted, evicted }"),
 ("VACUITY: assert(false) after the expiring nonce transactions of a block are removed", "        mined.append(&mut gone);\n", "        mined.append(&mut gone);\n        assert(false);\n"),
 ("VACUITY: assert(false) after several transactions are removed from the order", "            self.unlink(rank, size, Ghost(key), Ghost(base_fee));\n        }\n", "            self.unlink(rank, size, Ghost(key), Ghost(base_fee));\n        }\n        assert(false);\n"),
 ("VACUITY: assert(false) at the end of remove", "        Removed { removed, evicted }", "        assert(false);\n        Removed { removed, evicted }"),
 ("VACUITY: assert(false) after an eviction", "        evicted.txs.push(gone);", "        evicted.txs.push(gone);\n        assert(false);"),
 ("VACUITY: assert(false) after the builder's transactions are listed", "        let best = IndexedBest {", "        assert(false);\n        let best = IndexedBest {"),
 ("VACUITY: assert(false) when the builder takes a listed transaction", "            return Some(listed.stored);", "            assert(false);\n            return Some(listed.stored);"),
 ("VACUITY: assert(false) when the builder takes an unlocked transaction", "                return Some(stored);", "                assert(false);\n                return Some(stored);"),
 ("VACUITY: assert(false) when the builder has nothing left", "                return None;\n            };\n            let ghost stored", "                assert(false);\n                return None;\n            };\n            let ghost stored"),
 ("VACUITY: assert(false) after a transaction is added for the builder", "            assert(self.lanes@ =~= lanes.insert(l, turn));\n            lemma_added(", "            assert(false);\n            lemma_added("),
 ("VACUITY: assert(false) after an expiring nonce transaction is admitted", "        let most = self.pending.insert(&stored, true, self.base_fee);\n", "        let most = self.pending.insert(&stored, true, self.base_fee);\n        assert(false);\n"),
 ("VACUITY: assert(false) after a lane's transactions are moved", "        from.move_to(to, all, i, end, authorities, base_fee);\n", "        from.move_to(to, all, i, end, authorities, base_fee);\n        assert(false);\n"),
 ("VACUITY: assert(false) after a base fee change", "            lemma_reordered(order, ", "            assert(false);\n            lemma_reordered(order, "),
 ("VACUITY: assert(false) after the transactions are sorted for another base fee", "        let mut sorted: VecDeque<Listed<T>> = VecDeque::with_capacity(payable.len());\n", "        assert(false);\n        let mut sorted: VecDeque<Listed<T>> = VecDeque::with_capacity(payable.len());\n"),
 ("VACUITY: assert(false) after the lowest ranked transaction is popped", "                assert(*entries[0].0 == rank);\n", "                assert(*entries[0].0 == rank);\n                assert(false);\n"),
]

CRATE = pathlib.Path(__file__).resolve().parent
WORKSPACE = CRATE.parent.parent
JOBS = 4

def workspace(path):
    """A copy of the workspace with only this crate, so that each job builds in its own."""
    root = (WORKSPACE / "Cargo.toml").read_text()
    only = re.sub(r"^members = \[.*?^\]", 'members = ["crates/pool-core"]', root, flags=re.M | re.S)
    (path / "crates").mkdir(parents=True)
    (path / "Cargo.toml").write_text(only)
    shutil.copy(WORKSPACE / "Cargo.lock", path)
    shutil.copytree(CRATE, path / "crates/pool-core")
    return path

def check(mutant):
    name, a, b = mutant
    copy = free.get()
    try:
        files = {f: f.read_text() for f in (copy / "crates/pool-core/src").rglob("*.rs")}
        hits = [f for f, code in files.items() if a in code]
        if sum(code.count(a) for code in files.values()) != 1:
            return name, "SETUP ERROR: pattern not unique"
        hits[0].write_text(files[hits[0]].replace(a, b))
        env = {**os.environ, "CARGO_TARGET_DIR": str(copy / "target")}
        r = subprocess.run([copy / "crates/pool-core/verify.sh"], capture_output=True, text=True, env=env)
        hits[0].write_text(files[hits[0]])
    finally:
        free.put(copy)
    m = re.search(r"verification results:: \d+ verified, (\d+) errors", r.stdout + r.stderr)
    return name, "did not compile" if not m else "caught" if int(m.group(1)) else "MISSED"

ok = True
free = queue.Queue()
with tempfile.TemporaryDirectory() as copies, concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
    for job in range(JOBS):
        free.put(workspace(pathlib.Path(copies, str(job))))
    for name, verdict in pool.map(check, M):
        print(name, "|", verdict, flush=True)
        ok = ok and verdict == "caught"
sys.exit(not ok)
