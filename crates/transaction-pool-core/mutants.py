"""Injects one bug at a time and checks that Verus rejects it.

Usage: python3 mutants.py [runtime]
With "runtime", also reports whether the differential test catches each code bug.
"""
import glob, re, subprocess, sys

M = [
 ("put skips listing a key", "            index_add(&mut self.by_key, k, id);\n", "            // index_add(&mut self.by_key, k, id);\n"),
 ("take leaves listings behind", "            index_remove(&mut self.by_key, k, id);\n", "            // index_remove(&mut self.by_key, k, id);\n"),
 ("candidates skips the first transaction listed under a key", "                    let mut j: usize = 0;\n                    while j < l.len()", "                    let mut j: usize = 1;\n                    while j < l.len()"),
 ("candidates skips the last changed key", "        while i < changed.len()\n", "        while i + 1 < changed.len()\n"),
 ("candidates adds a transaction listed under no changed key", "                        cands.push(x);\n", "                        cands.push(x);\n                        cands.push(0);\n"),
 ("list removal keeps the id and drops the others", "        if x != id {\n            r.push(x);", "        if x == id {\n            r.push(x);"),
 ("list removal writes back the unfiltered list", "                index.insert(k, r);", "                index.insert(k, l);"),
 ("listing a transaction drops the key's existing list", "        Some(l) => l,\n        None => Vec::new(),", "        Some(_) => Vec::new(),\n        None => Vec::new(),"),
 ("add skips the duplicate-id check", "        if self.reads.contains_key(&id) {\n            return false;\n        }\n        self.put(id, reads);", "        self.put(id, reads);"),
 ("remove reports success without removing", "        let _ = self.take(id);\n        assert(self@ =~= old(self)@.remove(id));", "        assert(self@ =~= old(self)@.remove(id));"),
 ("take_stale omits a removed transaction from its result", "                let _ = self.take(id);\n                stale.push(id);", "                let _ = self.take(id);"),
 ("take_stale reports a transaction without removing it", "                let _ = self.take(id);\n                stale.push(id);", "                stale.push(id);"),
 ("has_readers answers for the wrong key", "        let read = self.by_key.contains_key(&k);", "        let read = self.by_key.contains_key(&(k ^ 1));"),
 ("len counts keys instead of transactions", "        self.reads.len()\n", "        self.by_key.len()\n"),
 ("contains looks in the wrong map", "        self.reads.contains_key(&id)\n    }", "        self.by_key.contains_key(&id)\n    }"),
 # vacuity probes: these must fail, or the contracts would be provable from a contradiction
 ("VACUITY: assert(false) at the end of take_stale", "        stale\n    }\n}", "        assert(false);\n        stale\n    }\n}"),
 ("VACUITY: assert(false) at the end of add", "        assert(self@ =~= old(self)@.insert(id, reads@));\n        true", "        assert(self@ =~= old(self)@.insert(id, reads@));\n        assert(false);\n        true"),
 ("VACUITY: assert(false) at the end of the usage check", "    assert(index@.contains_key(8));\n", "    assert(index@.contains_key(8));\n    assert(false);\n"),
 ("SPEC: usage check claims the stale transaction is still tracked", "    assert(!index@.contains_key(7));", "    assert(index@.contains_key(7));"),
]

runtime = len(sys.argv) > 1 and sys.argv[1] == "runtime"
files = {f: open(f).read() for f in sorted(glob.glob("src/*.rs"))}
try:
    for name, a, b in M:
        hits = [f for f, c in files.items() if c.count(a) == 1]
        if len(hits) != 1 or sum(c.count(a) for c in files.values()) != 1:
            print(name, "| SETUP ERROR: pattern not unique", flush=True)
            continue
        src = hits[0]
        open(src, "w").write(files[src].replace(a, b))
        r = subprocess.run(["./verify.sh"], capture_output=True, text=True)
        m = re.search(r"verification results:: (\d+) verified, (\d+) errors", r.stdout + r.stderr)
        if m and int(m.group(2)) > 0:
            verdict = "caught"
        elif m:
            verdict = "MISSED"
        else:
            verdict = "did not compile"
        tests = ""
        if runtime and not name.startswith(("VACUITY", "SPEC")):
            t = subprocess.run("cargo test -p tempo-transaction-pool-core 2>&1", shell=True, capture_output=True, text=True).stdout
            if "could not compile" in t:
                tests = "n/a"
            elif "FAILED" in t or "panicked" in t:
                tests = "caught"
            else:
                tests = "missed"
        print(name, "|", verdict, "|", tests, flush=True)
        open(src, "w").write(files[src])
finally:
    for f, c in files.items():
        open(f, "w").write(c)
