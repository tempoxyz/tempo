"""Injects one bug at a time and checks that Verus rejects it.

Usage: python3 mutants.py
"""
import glob, re, subprocess

M = [
 ("add keeps an outdated lane nonce", "            if lane.nonce > next {", "            if lane.nonce < next {"),
 ("add applies the lane limit to the lane's next nonce", "        if nonce > state_nonce && count >= limits", "        if count >= limits"),
 ("add accepts an underpriced replacement", "        if replaces && underpriced {", "        if replaces && !underpriced {"),
 ("add displaces the end of a lane that has pending transactions", "!replaces && index == 0 && lane.pending == 0 {", "!replaces && index == 0 {"),
 ("add displaces a transaction that frees no slot", "                    if still_blocked.is_none() {", "                    if true {"),
 ("add never removes the displaced transaction", "                evicted = self.remove_from_lane(lane, end);", ""),
 ("a replacement keeps the replaced transaction's authorities", "            self.authorities.remove(Ghost(key), &replaced.pooled.tx);", ""),
 ("submission ids repeat", "        self.next_id = id + 1;\n        assert(self.lanes@ =~= lanes.insert(l, lane));", "        self.next_id = id;\n        assert(self.lanes@ =~= lanes.insert(l, lane));"),
 ("pending ignores a gap at the start of the lane", "(pending == 0 || self.txs[pending - 1].nonce != nonce - 1) {", "(pending > 0 && self.txs[pending - 1].nonce != nonce - 1) {"),
 ("a lowered lane nonce leaves transactions pending", "if raised { before } else { 0 }", "before"),
 ("a nonce update removes the transaction at the new nonce", "    while lane.txs.len() > 0 && lane.txs[0].nonce < nonce", "    while lane.txs.len() > 0 && lane.txs[0].nonce <= nonce"),
 ("a nonce update leaves the authorities counted", "        authorities.remove(Ghost(key), &gone.stored.pooled.tx);", ""),
 ("eviction takes the lowest ranked transaction from the middle of a lane", "            TxKey::Lane(l, _) if pending => self.last_pending(l, oversized, Ghost(lowest->Lane_1)),\n", ""),
 ("eviction stops one transaction over the limit", "        self.len(pending) > limit.max_txs ||", "        self.len(pending) > limit.max_txs + 1 ||"),
 ("eviction ignores the size limit", " || self.size(pending) > limit.max_size as u128", ""),
 ("eviction doesn't report what it evicted", "            evicted.push(gone);", ""),
 ("eviction trims pending before queued", "        self.trim(limits, false, &mut evicted, Ghost(old(self)@));\n        self.trim(limits, true, &mut evicted, Ghost(old(self)@));", "        self.trim(limits, true, &mut evicted, Ghost(old(self)@));\n        self.trim(limits, false, &mut evicted, Ghost(old(self)@));"),
 ("equal tips evict the oldest first", "    (tip, u64::MAX - id)", "    (tip, id)"),
 ("the tip ignores the base fee", "        let left = max_fee - base_fee as u128;", "        let left = max_fee;"),
 ("a base fee change leaves queued ranks stale", "            self.queued = self.queued.at(Ghost(self.base_fee), base_fee);", ""),
 ("the oversized limit is ignored", "        self.trim_oversized(limits, &mut evicted);\n", ""),
 ("the oversized limit counts pending and queued apart", "queued <= limits.max_oversized - pending {", "queued <= limits.max_oversized {"),
 ("oversized pending transactions go before queued ones", "self.evict_one(true, queued == 0,", "self.evict_one(true, pending > 0,"),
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
 ("a removal by rank takes the transaction of another id", "        if !found {\n            self.order.insert(rank, ranked);", "        if false {\n            self.order.insert(rank, ranked);"),
 ("a removal by rank leaves an oversized transaction counted", "            self.oversized.remove_unordered(id, rank, Ghost(base_fee));", ""),
 ("a removal by rank loses the transaction it leaves", "            self.order.insert(rank, ranked);\n            assert(self.order@ =~= order);\n", ""),
 ("a removal forgets an authority that is still named", "*count.get() > 1 {", "*count.get() > 2 {"),
 # these must fail too, or the contracts would be provable from a contradiction
 ("VACUITY: assert(false) at the end of add", "        Ok(added)\n    }", "        assert(false);\n        Ok(added)\n    }"),
 ("VACUITY: assert(false) at the end of set_nonce", "        NonceUpdate { mined, promoted }", "        assert(false);\n        NonceUpdate { mined, promoted }"),
 ("VACUITY: assert(false) after a removal by rank", "        Some(ranked.stored)\n", "        assert(false);\n        Some(ranked.stored)\n"),
 ("VACUITY: assert(false) after an eviction", "            evicted.push(gone);", "            evicted.push(gone);\n            assert(false);"),
 ("VACUITY: assert(false) after the builder's transactions are listed", "        let best = Best {", "        assert(false);\n        let best = Best {"),
 ("VACUITY: assert(false) when the builder takes a listed transaction", "            return Some(listed.stored);", "            assert(false);\n            return Some(listed.stored);"),
 ("VACUITY: assert(false) when the builder takes an unlocked transaction", "                return Some(stored);", "                assert(false);\n                return Some(stored);"),
 ("VACUITY: assert(false) when the builder has nothing left", "                return None;\n            };\n            let ghost stored", "                assert(false);\n                return None;\n            };\n            let ghost stored"),
 ("VACUITY: assert(false) after a transaction is added for the builder", "            assert(self.lanes@ =~= lanes.insert(l, turn));\n            lemma_added(", "            assert(false);\n            lemma_added("),
]

files = {f: open(f).read() for f in sorted(glob.glob("src/*.rs"))}
try:
    for name, a, b in M:
        hits = [f for f, c in files.items() if a in c]
        if sum(c.count(a) for c in files.values()) != 1:
            print(name, "| SETUP ERROR: pattern not unique", flush=True)
            continue
        open(hits[0], "w").write(files[hits[0]].replace(a, b))
        r = subprocess.run(["./verify.sh"], capture_output=True, text=True)
        m = re.search(r"verification results:: \d+ verified, (\d+) errors", r.stdout + r.stderr)
        verdict = "did not compile" if not m else "caught" if int(m.group(1)) else "MISSED"
        print(name, "|", verdict, flush=True)
        open(hits[0], "w").write(files[hits[0]])
finally:
    for f, c in files.items():
        open(f, "w").write(c)
