import subprocess, re, sys, shutil, os
import glob
files={f:open(f).read() for f in sorted(glob.glob('src/*.rs'))}
M=[
 ("put skips indexing a footprint key", "            index_add(&mut self.index, k, id);\n", "            // index_add(&mut self.index, k, id);\n"),
 ("take leaves index entries behind", "            index_remove(&mut self.index, k, id);\n", "            // index_remove(&mut self.index, k, id);\n"),
 ("on_block never treats a footprint as stale", "                Some(e) => !Self::fp_holds(&e.fp, new_state),\n            };\n            if stale {", "                Some(e) => false && !Self::fp_holds(&e.fp, new_state),\n            };\n            if stale {"),
 ("on_block keeps the old footprint after re-validation", "                    let fp = rec.finish();\n                    let e2 = Entry { tx: e.tx, fp };", "                    let _fp = rec.finish();\n                    let e2 = Entry { tx: e.tx, fp: e.fp };"),
 ("stored comparison re-checked with > instead of >=", "(s.get(*key) >= *bound) == *res", "(s.get(*key) > *bound) == *res"),
 ("recorder compares with > instead of >=", "let b = self.state.get(k) >= bound;", "let b = self.state.get(k) > bound;"),
 ("candidates skips the first dependent of a key", "                    let mut j: usize = 0;\n                    while j < l.len()", "                    let mut j: usize = 1;\n                    while j < l.len()"),
 ("candidates skips the last changed key", "        while i < changed.len()\n", "        while i + 1 < changed.len()\n"),
 ("validator skips the first liquidity pool", "        let mut i: usize = 0;\n        while i < tx.liq_keys.len()", "        let mut i: usize = 1;\n        while i < tx.liq_keys.len()"),
 ("validator ignores the fee balance result", "        if !funded {", "        if false && !funded {"),
 ("validator accepts a wrong nonce", "        if n != tx.nonce {", "        if n > tx.nonce {"),
 ("index removal keeps the id and drops the others", "        if x != id {\n            r.push(x);", "        if x == id {\n            r.push(x);"),
 ("index removal writes back the unfiltered list", "                index.insert(k, r);", "                index.insert(k, l);"),
 ("add skips the duplicate-id check", "        if self.txs.contains_key(&id) {\n            return false;\n        }\n        let mut rec", "        let mut rec"),
 ("add admits without checking the verdict", "        if !ok {\n            return false;\n        }\n        let fp = rec.finish();\n        let e = Entry { tx, fp };", "        let fp = rec.finish();\n        let e = Entry { tx, fp };"),
 ("on_block drops an eviction from its report", "                    evicted.push(id);\n", ""),
 ("footprint check skips the first read", "        let mut i: usize = 0;\n        while i < fp.len()", "        let mut i: usize = 1;\n        while i < fp.len()"),
 ("remove reports success without removing", "        let _ = self.take(id);\n        assert(self@ =~= old(self)@.remove(id));", "        assert(self@ =~= old(self)@.remove(id));"),
 ("on_block evicts a transaction that re-validated", "                if ok {\n                    let fp = rec.finish();", "                if ok && id != 0 {\n                    let fp = rec.finish();"),
 ("on_block does not advance the tip", "        self.tip = Ghost(s1);\n        assert(self.sem(s1));\n        assert(self@ =~= naive_on_block", "        assert(self.sem(s1));\n        assert(self@ =~= naive_on_block"),
 ("take_stale never treats a footprint as broken", "                Some(e) => !Self::fp_holds(&e.fp, new_state),\n            };\n            if broken {", "                Some(e) => false && !Self::fp_holds(&e.fp, new_state),\n            };\n            if broken {"),
 ("take_stale omits a removed transaction from its result", "                stale.push(id);\n", ""),
 ("add_recorded skips the check that the reads still hold", "        if !Self::fp_holds(&fp, state) {\n            return false;\n        }\n", ""),
 ("has_deps answers for the wrong key", "        let b = self.index.contains_key(&k);", "        let b = self.index.contains_key(&(k ^ 1));"),
 # vacuity probes: these must fail, or the contracts would be provable from a contradiction
 ("VACUITY: assert(false) at the end of on_block", "        evicted\n    }\n}", "        assert(false);\n        evicted\n    }\n}"),
 ("VACUITY: assert(false) at the end of add", "        true\n    }\n\n    /// Advance to a new state. The caller passes every key whose value changed.\n    /// Only", "        assert(false);\n        true\n    }\n\n    /// Advance to a new state. The caller passes every key whose value changed.\n    /// Only"),
 ("VACUITY: assert(false) at the end of the usage check", "    assert(!pool@.contains_key(7));\n", "    assert(!pool@.contains_key(7));\n    assert(false);\n"),
 ("VACUITY: assert(false) in the validator's accept path", "                return true;\n            }\n            i += 1;", "                assert(false);\n                return true;\n            }\n            i += 1;"),
 ("SPEC: usage check claims the tx survives the drain", "    assert(!pool@.contains_key(7));\n", "    assert(pool@.contains_key(7));\n"),
]
runtime = len(sys.argv)>1 and sys.argv[1]=='runtime'
rows=[]
try:
    for name,a,b in M:
        hits=[f for f,c in files.items() if c.count(a)==1]
        if len(hits)!=1 or sum(c.count(a) for c in files.values())!=1:
            print(name,'| SETUP ERROR: pattern not unique',flush=True); continue
        src=hits[0]
        open(src,'w').write(files[src].replace(a,b))
        r=subprocess.run(['./verify.sh'],capture_output=True,text=True)
        txt=r.stdout+r.stderr
        m=re.search(r'verification results:: (\d+) verified, (\d+) errors',txt)
        if m and int(m.group(2))>0: v='caught (%s errors)'%m.group(2)
        elif m: v='MISSED'
        else: v='did not compile: '+(re.findall(r'^error.*',txt,re.M) or ['?'])[0][:80]
        t=''
        if runtime and not name.startswith(('VACUITY','SPEC')):
            env=dict(os.environ); 
            tr=subprocess.run('cargo test -p tempo-transaction-pool-core 2>&1',shell=True,capture_output=True,text=True)
            tt=tr.stdout
            if 'could not compile' in tt: t='n/a (does not compile)'
            elif re.search(r'test result: FAILED',tt) or 'panicked' in tt: t='caught'
            else: t='missed'
        rows.append((name,v,t)); print(name,'|',v,'|',t,flush=True)
        open(src,'w').write(files[src])
finally:
    for f,c in files.items(): open(f,'w').write(c)
