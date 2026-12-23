"""Injects one bug at a time and checks that Verus rejects it. Works on copies of the crate.

Usage: python3 mutants.py
"""
import concurrent.futures, os, pathlib, queue, re, shutil, subprocess, sys, tempfile

M = [
 ("add keeps an outdated lane nonce", "            if lane.nonce > next {", "            if lane.nonce < next {"),
 ("add applies the lane limit to the lane's next nonce", "nonce > state_nonce && count >= self.limits.max_txs_per_lane", "count >= self.limits.max_txs_per_lane"),
 ("add accepts an underpriced replacement", "            if self.is_underpriced(tx, replaced) {", "            if !self.is_underpriced(tx, replaced) {"),
 ("add displaces the end of a lane that has pending transactions", "!replaces && index == 0 && lane.pending == 0 {", "!replaces && index == 0 {"),
 ("add displaces a transaction that frees no slot", "                    if still_blocked.is_none() {", "                    if true {"),
 ("add never removes the displaced transaction", "                evicted = self.remove_from_lane(lane, end);", ""),
 ("a replacement keeps the replaced transaction's authorities", "            self.index.remove(replaced);\n", ""),
 ("submission ids repeat", "        self.next_id = id + 1;\n        assert(self.lanes@ =~= lanes.insert(l, lane));", "        self.next_id = id;\n        assert(self.lanes@ =~= lanes.insert(l, lane));"),
 ("pending ignores a gap at the start of the lane", "(pending == 0 || self.txs[pending - 1].nonce != nonce - 1) {", "(pending > 0 && self.txs[pending - 1].nonce != nonce - 1) {"),
 ("a lowered lane nonce leaves transactions pending", "if raised { before } else { 0 }", "before"),
 ("a nonce update removes the transaction at the new nonce", "    while lane.txs.len() > 0 && lane.txs[0].nonce < nonce", "    while lane.txs.len() > 0 && lane.txs[0].nonce <= nonce"),
 ("a nonce update leaves the transactions in the index", "        index.remove(&gone.stored);\n", ""),
 ("eviction takes the lowest ranked transaction from the middle of a lane", "                TxKey::Lane(l, _) if pending => self.last_pending(l, oversized, Ghost(lowest->Lane_1)),\n", ""),
 ("eviction stops one transaction over the limit", "        self.len(pending) > limit.max_txs ||", "        self.len(pending) > limit.max_txs + 1 ||"),
 ("eviction ignores the size limit", " || self.size(pending) > limit.max_size as u128", ""),
 ("eviction doesn't report what it evicted", "                evicted.push(gone);", ""),
 ("eviction trims pending before queued", "if self.is_over(false) {\n                (false, false)\n            } else if self.is_over(true) {\n                (false, true)\n", "if self.is_over(true) {\n                (false, true)\n            } else if self.is_over(false) {\n                (false, false)\n"),
 ("equal tips evict the oldest first", "    (tip, u64::MAX - id)", "    (tip, id)"),
 ("the tip ignores the base fee", "        let left = max_fee - base_fee as u128;", "        let left = max_fee;"),
 ("a base fee change leaves queued ranks stale", "            self.queued = self.queued.at(Ghost(self.base_fee), base_fee);", ""),
 ("the oversized limit is ignored", "(oversized, pending) = if oversized_pending", "(oversized, pending) = if false && oversized_pending"),
 ("the oversized limit counts pending and queued apart", "                > self.limits.max_oversized - oversized_pending {", "                > self.limits.max_oversized {"),
 ("oversized pending transactions go before queued ones", "(true, oversized_queued == 0)", "(true, oversized_pending > 0)"),
 ("the oversized limit evicts a transaction that isn't oversized", "        while oversized && !lane.txs[index].stored.pooled.tx.oversized", "        while false"),
 ("a removed transaction stays counted as oversized", "            self.oversized.remove(stored, base_fee);", ""),
 ("a base fee change leaves oversized ranks stale", "            oversized: self.oversized.at(Ghost(old_base_fee), base_fee),", "            oversized: self.oversized.at(Ghost(old_base_fee), 0),"),
 ("a transaction below the known nonce leaves the lane there", "            self.lower(lane, state_nonce);", ""),
 ("the transaction that became next is not noted as ready", "        pending.mark(&lane.txs[index].stored, true, base_fee);", ""),
 ("the transaction that was next stays noted as ready", "        pending.mark(&lane.txs[index].stored, false, base_fee);", ""),
 ("the builder gets transactions that can't pay", "                    if let Some(tip) = rank.0 {", "                    let tip = rank.0.unwrap_or(0);\n                    if true {"),
 ("the builder prefers unlocked transactions of the same tip", "tip > last.tip || tip == last.tip && place.1 < last.id", "tip >= last.tip"),
 ("the builder takes a transaction before its turn", "                if !ready || overridden {", "                if overridden {"),
 ("the builder takes a replaced transaction", "                if !ready || overridden {", "                if !ready {"),
 ("the builder forgets a transaction that isn't ready", "                        turn.waiting.insert(nonce, Some(listed.stored));", ""),
 ("the builder doesn't unlock the next nonce", "            self.unlock(&turn, nonce + 1);", ""),
 ("a skipped lane keeps its unlocked transaction", "            self.lock(&turn);\n        }\n        self.lanes.insert(l, Turn", "        }\n        self.lanes.insert(l, Turn"),
 ("the builder takes a late transaction out of order", "            if place.is_some() && !(nonce == at && late) {", "            if place.is_some() {"),
 ("a late replacement leaves the replaced transaction", "                turn.waiting.insert(nonce, None);", ""),
 ("a replacement that raises only one fee is accepted", "< self.bumped(replaced.max_fee) || lower(", "< self.bumped(replaced.max_fee) && lower("),
 ("the price bump is rounded down", "        raised / 100 + if raised % 100 == 0 { 0 } else { 1 }", "        raised / 100"),
 ("add accepts a transaction the pool has", "        if self.index.get(&tx.hash).is_some() {\n", "        if false {\n"),
 ("a second expiring nonce transaction with the same slot is accepted", " || self.index.get_expiring(&slot).is_some()", ""),
 ("an expiring nonce transaction ignores the authority limit", "            return Err(Reject::AuthorityFull(tx.authorities[blocked].unwrap()));\n        }\n        if id ==", "        }\n        if id =="),
 ("a removed transaction is still found by hash", "    {\n        self.authorities.remove(Ghost(stored.key), &stored.pooled.tx);\n        self.by_hash.remove(&stored.pooled.tx.hash);", "    {\n        self.authorities.remove(Ghost(stored.key), &stored.pooled.tx);"),
 ("an update to nonce 0 removes the expiring nonce transaction", "            if nonce > 0 {\n                if let Some(stored) = self.remove_expiring(slot)", "            if true {\n                if let Some(stored) = self.remove_expiring(slot)"),
 ("an update doesn't report the expiring nonce transaction it removed", "                    mined.push(stored);\n", ""),
 ("an update leaves the pool over its limits", "        let evicted = self.discard();\n        Updated", "        let evicted = Vec::new();\n        Updated"),
 ("the builder takes a replaced expiring nonce transaction", "                if self.added.contains_key(id) {", "                if false {"),
 ("a late expiring nonce replacement leaves the replaced transaction", "                    self.unlocked.remove(&replaced);", ""),
 ("a removal forgets an authority that is still named", "*count.get() > 1 {", "*count.get() > 2 {"),
 # these must fail too, or the contracts would be provable from a contradiction
 ("VACUITY: assert(false) at the end of add", "        added.evicted = self.discard();\n        Ok(added)", "        added.evicted = self.discard();\n        assert(false);\n        Ok(added)"),
 ("VACUITY: assert(false) at the end of set_nonce", "        NonceUpdate { mined, promoted }", "        assert(false);\n        NonceUpdate { mined, promoted }"),
 ("VACUITY: assert(false) at the end of accept", "            added.displaced = evicted;\n        }\n", "            added.displaced = evicted;\n        }\n        assert(false);\n"),
 ("VACUITY: assert(false) after adding an expiring nonce transaction", "        let evicted = self.discard();\n        Ok(Added {", "        let evicted = self.discard();\n        assert(false);\n        Ok(Added {"),
 ("VACUITY: assert(false) at the end of update", "        let evicted = self.discard();\n        Updated", "        let evicted = self.discard();\n        assert(are_distinct(nonces@) ==> false);\n        Updated"),
 ("VACUITY: assert(false) after an eviction", "            evicted.push(gone);", "            evicted.push(gone);\n            assert(false);"),
 ("VACUITY: assert(false) after the builder's transactions are listed", "        let best = Best {", "        assert(false);\n        let best = Best {"),
 ("VACUITY: assert(false) when the builder takes a listed transaction", "            return Some(listed.stored);", "            assert(false);\n            return Some(listed.stored);"),
 ("VACUITY: assert(false) when the builder takes an unlocked transaction", "                return Some(stored);", "                assert(false);\n                return Some(stored);"),
 ("VACUITY: assert(false) when the builder has nothing left", "                return None;\n            };\n            let ghost stored", "                assert(false);\n                return None;\n            };\n            let ghost stored"),
 ("VACUITY: assert(false) after a transaction is added for the builder", "            assert(self.lanes@ =~= lanes.insert(l, turn));\n            lemma_added(", "            assert(false);\n            lemma_added("),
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
        files = {f: f.read_text() for f in (copy / "crates/pool-core/src").glob("*.rs")}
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
