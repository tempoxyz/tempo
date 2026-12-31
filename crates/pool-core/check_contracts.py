"""Checks that every operation in interface.rs has the same contract: wf() is kept, and the result is
what the rule of the same name gives for the same arguments. Also that src/spec/ has no code to run,
that PoolCore and Best have no function that isn't in the interface, and that no property or example is
gone.

Usage: python3 check_contracts.py
"""
import pathlib, re, sys

SRC = pathlib.Path(__file__).resolve().parent / "src"
INTERFACE = SRC / "spec/interface.rs"
TRUSTED = SRC / "trusted.rs"

# What this needs besides wf(). It is the only one.
REQUIRES = {
    "BestOperations::add": "old(self).wf(), old(self)@.has_free_id(stored@),",
}
# A field of the pool instead of a rule.
FIELDS = {"PoolOperations::base_fee"}
# All that PoolCore and Best implement. An impl of their own could hide a function of the interface.
IMPLS = {
    "pool_core.rs": ["View for PoolCore<T>", "PoolOperations<T> for PoolCore<T>", "View for Best<T>",
                     "BestOperations<T> for Best<T>"],
    "lib.rs": ["std::fmt::Debug for PoolCore<T>", "std::fmt::Debug for Best<T>"],
}
# What is proved about the rules. One that is taken out has to be taken out here too.
PROOFS = {
    "properties.rs": ["enforce_works", "lanes_are_limited", "replacement_is_accepted", "full_means_victim",
                      "has_one_lowest", "something_is_evictable", "has_one_last_pending", "eviction_strands_nothing",
                      "has_one_best", "take_follows_nonces", "add_keeps_nonces"],
    "examples.rs": ["gaps", "blocks_and_reorgs", "ahead_of_the_update", "ranking", "eviction_from_the_end", "queued_first", "building"],
}

def code_of(path):
    return re.sub(r"//.*", "", path.read_text())

def split(params):
    """Splits at the commas that aren't inside brackets."""
    parts, depth = [""], 0
    for char in params:
        depth += (char in "<([") - (char in ">)]")
        if char == "," and depth == 0:
            parts.append("")
        else:
            parts[-1] += char
    return [part.strip() for part in parts if part.strip()]

def problem(owner, name, params, returned, contract):
    """What is wrong with the contract, or None."""
    receiver, *rest = split(params) if "self" in params else [None, *split(params)]
    # The rule gets each argument in order, as it is, dereferenced or as its view.
    args = ", ".join(rf"\*?{re.escape(param.split(':')[0])}@?" for param in rest)
    call = rf"{name}\({args}\)"
    result = returned and re.fullmatch(r"\((\w+): (.+)\)", returned)
    if returned and not result:
        return "the result has no name"
    is_state = result and result[2].split("<")[0] in ("Self", "Self::Best")
    value = result and rf"{result[1]}" + ("@" if is_state else r"(\.deep_view\(\))?")
    if receiver == "&mut self":
        requires = "old(self).wf(),"
        after = rf"\(final\(self\)@, {value}\)" if result else r"final\(self\)@"
        ensures = rf"final\(self\)\.wf\(\), {after} == old\(self\)@\.{call},"
    elif not result:
        return "it returns nothing"
    else:
        requires = "self.wf()," if receiver else None
        kept = rf"{result[1]}\.wf\(\), " if is_state else ""
        if receiver is None:
            rule = rf"Pool::{call}"
        elif receiver == "&self":
            rule = rf"self@\.{name}" if f"{owner}::{name}" in FIELDS else rf"self@\.{call}"
        else:
            return f"it takes {receiver}"
        ensures = rf"{kept}{value} == {rule},"
    requires = REQUIRES.get(f"{owner}::{name}", requires)
    requires = f"requires {re.escape(requires)} " if requires else ""
    if not re.fullmatch(rf"{requires}ensures {ensures}", contract):
        return "it is not wf() and one equality with the rule of its name"

def main():
    problems, checked = [], 0
    code = code_of(INTERFACE)
    owner = None
    for item in re.finditer(r"^pub trait (\w+)<T>|^( *)((?:\w+ )*)fn (\w+)([^;]*);", code, re.M):
        impl, _, kind, name, signature = item.groups()
        if impl:
            owner = impl
        elif not {"spec", "proof"} & set(kind.split()):
            checked += 1
            parts = re.fullmatch(r"\((.*?)\)(?: -> (\(\w+: .+?\)|\S+))? ((?:requires|ensures) .*)", " ".join(signature.split()))
            found = "it isn't a plain function" if kind else (
                problem(owner, name, *parts.groups()) if parts else "it has no contract")
            if found:
                problems.append(f"{owner}::{name}: {found}")
    if checked != len(re.findall(r"\bfn\b", code)) - len(re.findall(r"\b(?:spec|proof) fn\b", code)) or not checked:
        problems.append("interface.rs: not every function was read")
    if re.search(r"external|\bassume|\badmit\b", code):
        problems.append("interface.rs: a contract is assumed instead of proved")
    # Verus takes assumptions only from code marked as trusted.
    trusted = [(path.name, item) for path in SRC.rglob("*.rs")
               for item in re.findall(r"verus::trusted\b[^\]]*\]\s*(.*)", code_of(path))]
    if sorted(trusted) != [("lib.rs", "mod trusted;"), ("rules.rs", "pub enum NonceId {")]:
        problems.append("more than trusted.rs and NonceId is trusted")
    if len(re.findall(r"\baxiom\b", code_of(TRUSTED))) != 1 or re.search(r"\bassume|\badmit\b", code_of(TRUSTED)):
        problems.append("trusted.rs: it assumes more than hashing_works")
    # The other external bodies there are types.
    if re.findall(r"(?<!spec )\bfn (\w+)", code_of(TRUSTED)) != ["hashing_works", "pop_first"]:
        problems.append("trusted.rs: it takes more functions for granted than pop_first")
    # Only spec and proof functions may have a body there, and only the interface declares others.
    for path in (SRC / "spec").rglob("*.rs"):
        for kind, name, end in re.findall(r"((?:[\w()]+ )*)\bfn (\w+)[^;{]*([;{])", code_of(path)):
            if not {"spec", "proof"} & set(kind.split()) and (path != INTERFACE or end == "{"):
                problems.append(f"{path.name}: {name} is implementation")
    for name, proofs in PROOFS.items():
        if re.findall(r"^(?:pub )?proof fn (\w+)", code_of(SRC / "spec" / name), re.M) != proofs:
            problems.append(f"{name}: it doesn't have exactly the proofs listed here")
    # Nothing else may be public that isn't in the interface.
    if re.findall(r"\bpub\b.*", code_of(SRC / "pool_core.rs")) != ["pub struct PoolCore<T> {", "pub struct Best<T> {"]:
        problems.append("pool_core.rs: it makes more than PoolCore and Best public")
    for path in SRC.rglob("*.rs"):
        code = code_of(path)
        if path.parent == SRC and path.name in IMPLS:
            impls = [" ".join(impl.split()) for impl in re.findall(r"\bimpl\b([^{]*)\{", code)]
            if impls != [f"<T> {impl}" for impl in IMPLS[path.name]]:
                problems.append(f"{path.name}: PoolCore and Best implement something else than expected")
        elif re.search(r"\bPoolCore\b|(?<!type )(?<!Self::)\bBest\b", code):
            problems.append(f"{path.name}: only pool_core.rs and lib.rs may use PoolCore and Best")
    lib = code_of(SRC / "lib.rs")
    if re.findall(r"\bpub (?:mod|use) (\w+)", lib) != ["spec", "pool_core", "spec"] or re.search(r"\bpub fn\b", lib):
        problems.append("lib.rs: it makes more than spec, PoolCore and Best public")
    print("\n".join(problems) or f"{checked} contracts have the form")
    return bool(problems)

if __name__ == "__main__":
    sys.exit(main())
