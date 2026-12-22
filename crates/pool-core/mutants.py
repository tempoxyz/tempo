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
 ("add never removes the displaced transaction", "                self.remove_from_lane(lane, end);", ""),
 ("a replacement keeps the replaced transaction's authorities", "            self.authorities.remove(Ghost(key), &lane.txs[index].tx);", ""),
 ("submission ids repeat", "        self.next_id = id + 1;\n        assert(self.lanes@ =~= lanes.insert(l, lane));", "        self.next_id = id;\n        assert(self.lanes@ =~= lanes.insert(l, lane));"),
 ("pending ignores a gap at the start of the lane", "(pending == 0 || self.txs[pending - 1].nonce != nonce - 1) {", "(pending > 0 && self.txs[pending - 1].nonce != nonce - 1) {"),
 ("a lowered lane nonce leaves transactions pending", "if raised { before } else { 0 }", "before"),
 ("a nonce update removes the transaction at the new nonce", "    while lane.txs.len() > 0 && lane.txs[0].nonce < nonce", "    while lane.txs.len() > 0 && lane.txs[0].nonce <= nonce"),
 ("a nonce update leaves the authorities counted", "        authorities.remove(Ghost(key), &gone.tx);", ""),
 ("eviction takes the lowest ranked transaction from the middle of a lane", "            TxKey::Lane(l, _) if pending => self.last_pending(l, oversized, Ghost(lowest->Lane_1)),\n", ""),
 ("eviction stops one transaction over the limit", "        self.len(pending) > limit.max_txs ||", "        self.len(pending) > limit.max_txs + 1 ||"),
 ("eviction ignores the size limit", " || self.size(pending) > limit.max_size as u128", ""),
 ("eviction doesn't report what it evicted", "        evicted.push(victim);", ""),
 ("eviction trims pending before queued", "        self.trim(limits, false, &mut evicted, Ghost(old(self)@));\n        self.trim(limits, true, &mut evicted, Ghost(old(self)@));", "        self.trim(limits, true, &mut evicted, Ghost(old(self)@));\n        self.trim(limits, false, &mut evicted, Ghost(old(self)@));"),
 ("equal tips evict the oldest first", "    (tip, u64::MAX - id)", "    (tip, id)"),
 ("the tip ignores the base fee", "        let left = max_fee - base_fee as u128;", "        let left = max_fee;"),
 ("a base fee change leaves queued ranks stale", "            self.queued.rebase(Ghost(self.base_fee), base_fee);", ""),
 ("the oversized limit is ignored", "        self.trim_oversized(limits, &mut evicted);\n", ""),
 ("the oversized limit counts pending and queued apart", "queued <= limits.max_oversized - pending {", "queued <= limits.max_oversized {"),
 ("oversized pending transactions go before queued ones", "self.evict_one(true, queued == 0,", "self.evict_one(true, pending > 0,"),
 ("the oversized limit evicts a transaction that isn't oversized", "        while oversized && !lane.txs[index].tx.oversized", "        while false"),
 ("a removed transaction stays counted as oversized", "            self.oversized.remove(key, tx, id, base_fee);", ""),
 ("a base fee change leaves oversized ranks stale", "        self.oversized.rebase(Ghost(old_base_fee), base_fee);", ""),
 # these must fail too, or the contracts would be provable from a contradiction
 ("VACUITY: assert(false) at the end of add", "        Ok(Added { id, pending, displaced, promoted })", "        assert(false);\n        Ok(Added { id, pending, displaced, promoted })"),
 ("VACUITY: assert(false) at the end of set_nonce", "        NonceUpdate { mined, promoted }", "        assert(false);\n        NonceUpdate { mined, promoted }"),
 ("VACUITY: assert(false) after an eviction", "        self.remove(victim);", "        self.remove(victim);\n        assert(false);"),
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
