//! TIP-1154 zone account properties on a Tempo chain the harness executes.

use std::collections::BTreeMap;

use ephyra::prelude::{Config, GenExt as _, check};
use tempo_fuzz_types::{ErrorClass, TempoHarnessOutcome, TxIndex, TxOutcome};
use zone_fuzz_pbt::{OutcomeCheck, Scenario, gen_scenario, shrink_scenario};

fn run(s: &Scenario) -> Result<(), String> {
    let built = s.build();
    let (outcome, rejection) = zone_fuzz_harness::run(built.input);
    if let Some(rejection) = rejection {
        let reason = format!("{rejection:?}");
        let kind: String = reason.split(':').take(3).collect::<Vec<_>>().join(":");
        ephyra::signature(format!("rejection {}", kind.chars().take(80).collect::<String>()));
        return Err(format!("rejected: {reason}"));
    }
    let TempoHarnessOutcome::Blockchain(outcome) = outcome else {
        return Err("not a blockchain outcome".into());
    };
    // Known harness false positive: the signature checks read commitments through views that skip
    // the zone's Tempo commitment overlay, so a migrated delegate's quorum on its primitive grant
    // reads as a key type mismatch (see delegate_explore).
    let known = |f: &&tempo_fuzz_types::InvariantFailure| {
        f.violation.id == "TEMPO-ACCOUNT-ACCESS-KEY-TYPE"
            && f.violation.detail.ends_with("signs as key type Some(3) under a grant of key type 0")
    };
    if let Some(failure) = outcome.invariant_failures.iter().find(|f| !known(f)) {
        ephyra::signature(format!("invariant {}", failure.violation.id));
        return Err(format!("{:#?}", outcome.invariant_failures));
    }
    if outcome.error != ErrorClass::None {
        ephyra::signature(format!("error {:?}", outcome.error));
        return Err(format!("execution stopped: {:?}", outcome.error));
    }
    let receipts: BTreeMap<(u64, u64), _> = outcome
        .receipts
        .iter()
        .filter_map(|r| match r.tx {
            TxIndex::Input(j) => Some(((r.block_index, j), r)),
            TxIndex::Synthesized(_) => None,
        })
        .collect();
    for e in &built.expect {
        let receipt = receipts.get(&(e.block, e.index));
        if let Some(expected) = e.included
            && receipt.is_some() != expected
        {
            let kind: String = e
                .why
                .split([',', '('])
                .next()
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_ascii_digit())
                .collect();
            let extra = e.why.split("; ").nth(1).unwrap_or_default();
            let extra: String = extra.split(['(', ',', ':']).next().unwrap_or_default().into();
            ephyra::signature(format!("inclusion expected={expected} {kind} {extra}"));
            return Err(format!(
                "zone block {} tx {} from {}: included {}, model says {expected} ({})",
                e.block,
                e.index,
                e.from,
                receipt.is_some(),
                e.why
            ));
        }
        if let (Some(receipt), Some(check)) = (receipt, &e.outcome) {
            let ok = match check {
                OutcomeCheck::Returns(bytes) => {
                    receipt.outcome == TxOutcome::Success && &receipt.output == bytes
                }
                OutcomeCheck::ReturnsOneOf(options) => {
                    receipt.outcome == TxOutcome::Success && options.contains(&receipt.output)
                }
                OutcomeCheck::Fails => receipt.outcome != TxOutcome::Success,
                OutcomeCheck::Succeeds => receipt.outcome == TxOutcome::Success,
                OutcomeCheck::Reverts(data) => {
                    receipt.outcome == TxOutcome::Revert && &receipt.output == data
                }
                OutcomeCheck::GasUsed(options) => {
                    receipt.outcome == TxOutcome::Success
                        && options.contains(&receipt.gas.tx_gas_used())
                }
            };
            if !ok {
                let call = s.zone[e.block as usize]
                    .iter()
                    .map(|op| format!("{:?}", op.call))
                    .collect::<Vec<_>>();
                let _ = call;
                ephyra::signature(format!("outcome {:?}", std::mem::discriminant(check)));
                return Err(format!(
                    "zone block {} tx {} from {}: receipt {:?} output {} gas {}, model expects {check:?} ({}) {:?}",
                    e.block, e.index, e.from, receipt.outcome, receipt.output, receipt.gas.tx_gas_used(), e.why, receipt.gas
                ));
            }
        }
    }
    ephyra::cover(
        built
            .expect
            .iter()
            .any(|e| e.included == Some(true) && e.why.starts_with("quorum")),
        "a quorum transaction included",
    );
    ephyra::cover(
        built.committed.last().is_some_and(|c| !c.is_empty()),
        "a commitment on Tempo",
    );
    ephyra::cover(
        built
            .expect
            .iter()
            .any(|e| e.included == Some(false) && e.why.starts_with("root key, commitment at anchor: true")),
        "a retired root key refused",
    );
    ephyra::cover(
        built
            .expect
            .iter()
            .any(|e| e.included == Some(true) && e.why.contains("authorizes")),
        "an access key authorized",
    );
    ephyra::cover(
        built
            .expect
            .iter()
            .any(|e| e.included == Some(true) && e.why.contains("access key")),
        "an access key used",
    );
    ephyra::cover(
        built
            .expect
            .iter()
            .any(|e| e.included == Some(true) && e.why.contains("grant: true")),
        "a delegate granted",
    );
    ephyra::cover(
        built
            .expect
            .iter()
            .any(|e| e.included == Some(true) && e.why.contains("grant: false")),
        "a delegate used",
    );
    ephyra::cover(
        built.expect.iter().any(|e| e.included == Some(true)
            && e.why.contains("grant: false")
            && e.outcome.is_some()),
        "a delegate used with an outcome",
    );
    ephyra::cover(
        built.expect.iter().any(|e| e.included == Some(false) && e.why.contains("delegate")),
        "a delegate refused",
    );
    ephyra::cover(
        built.expect.iter().any(|e| e.outcome.is_some()),
        "an outcome checked",
    );
    Ok(())
}

#[test]
fn zone_accounts_follow_tempo_commitments() {
    let config = Config::default()
        .tests(200)
        .name("zone_accounts_follow_tempo_commitments");
    let generator = gen_scenario.with_shrink(shrink_scenario);
    check(&config, generator, |s: Scenario| run(&s)).assert_passed();
}


/// Tallies what the scenarios exercise: expectations by kind, and each account check's counts.
#[test]
#[ignore]
fn stats() {
    use ephyra::prelude::Source;
    let mut kinds: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut outcomes = 0u64;
    for seed in 0..500u64 {
        let s = Source::new(seed, 100).draw(&gen_scenario);
        let built = s.build();
        for e in &built.expect {
            let kind: String = e.why.split(['(', ',']).next().unwrap_or_default().chars().filter(|c| !c.is_ascii_digit()).collect();
            let extra = e.why.split("; ").nth(1).map(|x| x.split([' ', '(']).next().unwrap_or_default().to_string()).unwrap_or_default();
            let entry = kinds.entry(format!("{kind} {extra} included={:?}", e.included)).or_default();
            entry.0 += 1;
            outcomes += u64::from(e.outcome.is_some());
            if let Some(o) = &e.outcome { *kinds.entry(format!("outcome {}", format!("{o:?}").chars().take(90).collect::<String>())).or_default() = (kinds.get(&format!("outcome {}", format!("{o:?}").chars().take(90).collect::<String>())).map_or(0, |e| e.0) + 1, 0); }
        }
        let (TempoHarnessOutcome::Blockchain(outcome), _) = zone_fuzz_harness::run(built.input) else { continue };
        for (id, c) in outcome.invariant_counts {
            let entry = counts.entry(id).or_default();
            entry.0 += c.armed;
            entry.1 += c.evaluated;
        }
    }
    for (k, (n, _)) in &kinds {
        println!("{n:>6}  {k}");
    }
    println!("outcome checks: {outcomes}");
    for (id, (armed, evaluated)) in &counts {
        println!("{armed:>8} {evaluated:>8}  {id}");
    }
}


#[test]
#[ignore]
fn gas_explore() {
    use zone_fuzz_pbt::{Actor, Auth, Extra, Fork, OwnerSet, Target, ZoneCall, ZoneOp};
    let targets = [
        Target::Actor(Actor::Account(0)),
        Target::Actor(Actor::Account(1)),
        Target::Actor(Actor::Eoa(0)),
        Target::Actor(Actor::Eoa(1)),
        Target::Actor(Actor::Eoa(2)),
        Target::Identity,
        Target::Precompile,
        Target::Nobody,
    ];
    for fork in [Fork::T14, Fork::T15] {
        for target in targets {
            let s = Scenario {
                fork,
                recover: false,
                initial: vec![
                    OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                    OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                    OwnerSet { owners: vec![(2, 1)], threshold: 1 },
                ],
                l1: vec![vec![]],
                zone: vec![vec![ZoneOp {
                    from: Actor::Eoa(1),
                    auth: Auth::Root,
                    call: ZoneCall::GasProbe(target),
                    extra: Extra::None,
                }]],
            };
            let built = s.build();
            let (outcome, rejection) = zone_fuzz_harness::run(built.input);
            let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
            let r = outcome.receipts.iter().find(|r| matches!(r.tx, TxIndex::Input(_)));
            println!(
                "{fork:?} {target:?}: rejection={} {:?}",
                rejection.is_some(),
                r.map(|r| (r.outcome.clone(), alloy_primitives::U256::from_be_slice(&r.output), r.gas))
            );
        }
    }
}


#[test]
#[ignore]
fn admin_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Extra, Fork, OwnerSet, ZoneCall, ZoneOp};
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).try_init();
    for extra in [Extra::Authorize(AccessKey::Eoa(1)), Extra::AuthorizeAdmin(AccessKey::Eoa(1))] {
        let s = Scenario {
            fork: Fork::T15,
            recover: false,
            initial: vec![
                OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                OwnerSet { owners: vec![(2, 1)], threshold: 1 },
            ],
            l1: vec![vec![]],
            zone: vec![vec![ZoneOp {
                from: Actor::Eoa(2),
                auth: Auth::Root,
                call: ZoneCall::SelfCall,
                extra,
            }]],
        };
        let built = s.build();
        let (outcome, rejection) = zone_fuzz_harness::run(built.input);
        let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
        println!("{extra:?}: rejection={rejection:?} receipts={}", outcome.receipts.len());
    }
}


#[test]
#[ignore]
fn keyauth_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Callee, Extra, Fork, OwnerSet, ZoneCall, ZoneOp};
    let keys = [AccessKey::Fresh(0)];
    for fork in [Fork::T14, Fork::T15] {
        for from in 0..1u8 {
            for key in keys {
                for callee in [vec![Callee::Portal], vec![Callee::Portal, Callee::Portal], vec![Callee::Portal; 3], vec![Callee::Spare(0), Callee::Spare(1), Callee::Spare(2), Callee::Portal]] {
                    let s = Scenario {
                        fork,
                        recover: false,
                        initial: vec![
                            OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                            OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                            OwnerSet { owners: vec![(2, 1)], threshold: 1 },
                        ],
                        l1: vec![vec![]],
                        zone: vec![vec![ZoneOp {
                            from: Actor::Eoa(from),
                            auth: Auth::Root,
                            call: ZoneCall::Batch { calls: callee.clone(), listed: vec![], keys: 0 },
                            extra: Extra::Authorize(key),
                        }]],
                    };
                    let built = s.build();
                    let (outcome, _rejection) = zone_fuzz_harness::run(built.input);
                    let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
                    let r = outcome.receipts.iter().find(|r| matches!(r.tx, TxIndex::Input(_)));
                    println!(
                        "{fork:?} from {from} key {key:?} {callee:?}: {:?}",
                        r.map(|r| (r.outcome.clone(), r.gas.tx_gas_used()))
                    );
                }
            }
        }
    }
}


#[test]
#[ignore]
fn forward_explore() {
    use zone_fuzz_pbt::{Actor, Auth, Extra, Fork, L1Op, OwnerSet, Target, ZoneCall, ZoneOp};
    for call in [
        ZoneCall::Probe(Target::Actor(Actor::Account(0))),
        ZoneCall::Probe(Target::Nobody),
        ZoneCall::GetCommitment(Target::Actor(Actor::Account(0))),
        ZoneCall::Marker(Target::Actor(Actor::Account(0))),
        ZoneCall::Update(OwnerSet { owners: vec![(0, 1)], threshold: 1 }),
    ] {
        let s = Scenario {
            fork: Fork::T15,
            recover: false,
            initial: vec![
                OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                OwnerSet { owners: vec![(2, 1)], threshold: 1 },
            ],
            l1: vec![vec![L1Op::Register(0)], vec![]],
            zone: vec![vec![], vec![ZoneOp {
                from: Actor::Eoa(1),
                auth: Auth::Root,
                call: ZoneCall::Forward(Box::new(call.clone())),
                extra: Extra::None,
            }]],
        };
        let built = s.build();
        let (outcome, rejection) = zone_fuzz_harness::run(built.input);
        let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
        let r = outcome.receipts.iter().find(|r| matches!(r.tx, TxIndex::Input(_)));
        println!(
            "{call:?}: rejection={} {:?} expect {:?}",
            rejection.is_some(),
            r.map(|r| (r.outcome.clone(), r.output.clone())),
            built.expect.last().map(|e| e.outcome.clone())
        );
    }
}


#[test]
#[ignore]
fn delegate_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Approvals, Auth, Extra, Fork, L1Op, OwnerSet, Pick, ZoneCall, ZoneOp};
    for (fork, migrate, early, gap) in [(Fork::T15, true, false, false), (Fork::T15, true, false, true)] {
        let s = Scenario {
            fork,
            recover: false,
            initial: vec![
                OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                OwnerSet { owners: vec![(2, 1)], threshold: 1 },
            ],
            l1: vec![
                if early {
                    vec![L1Op::Register(0), L1Op::Migrate { eoa: 2, owners: OwnerSet { owners: vec![(5, 1)], threshold: 1 } }]
                } else {
                    vec![L1Op::Register(0)]
                },
                if migrate && !early {
                    vec![L1Op::Migrate { eoa: 2, owners: OwnerSet { owners: vec![(5, 1)], threshold: 1 } }]
                } else {
                    vec![]
                },
                vec![],
            ],
            zone: {
                let mut zone = vec![
                vec![ZoneOp {
                    from: Actor::Account(0),
                    auth: Auth::Quorum(Pick::Anchored, Approvals::Minimal),
                    call: ZoneCall::SelfCall,
                    extra: Extra::Authorize(AccessKey::Eoa(2)),
                }],
                vec![ZoneOp {
                    from: Actor::Eoa(0),
                    auth: Auth::Root,
                    call: ZoneCall::GetCommitment(zone_fuzz_pbt::Target::Actor(Actor::Eoa(2))),
                    extra: Extra::None,
                }, ZoneOp {
                    from: Actor::Account(0),
                    auth: Auth::Quorum(Pick::Anchored, Approvals::Minimal),
                    call: ZoneCall::TxKey,
                    extra: Extra::Delegate { who: Actor::Eoa(2), pick: Pick::Anchored, approvals: Approvals::Minimal, grant: false },
                }],
            ];
                if gap { zone.insert(1, vec![]); }
                zone
            },
        };
        let built = s.build();
        for e in &built.expect {
            println!("expect {} {} included={:?} {:?} {}", e.block, e.index, e.included, e.outcome, e.why);
        }
        let (outcome, rejection) = zone_fuzz_harness::run(built.input);
        let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
        println!("{fork:?} migrate={migrate} early={early} gap={gap}: rejection={:?}", rejection.map(|r| format!("{r:?}")));
        for f in &outcome.invariant_failures {
            println!("  invariant {} {}", f.violation.id, f.violation.detail);
        }
        for r in &outcome.receipts {
            println!("  receipt {} {:?} {:?} out={}", r.block_index, r.tx, r.outcome, r.output);
        }
    }
}


#[test]
#[ignore]
fn scope_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Extra, Fork, OwnerSet, Scope, Target, ZoneCall, ZoneOp};
    for scope in [Scope::NoCalls, Scope::Token, Scope::TokenTransfer, Scope::TokenTo(Target::Actor(Actor::Eoa(2))), Scope::Own, Scope::OwnSelector] {
        for call in [ZoneCall::SelfCall, ZoneCall::Transfer(Target::Actor(Actor::Eoa(2))), ZoneCall::Approve(Target::Actor(Actor::Eoa(0)))] {
            let s = Scenario {
                fork: Fork::T15,
                recover: false,
                initial: vec![
                    OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                    OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                    OwnerSet { owners: vec![(2, 1)], threshold: 1 },
                ],
                l1: vec![vec![]],
                zone: vec![vec![ZoneOp {
                    from: Actor::Eoa(1),
                    auth: Auth::Root,
                    call: call.clone(),
                    extra: Extra::AuthorizeScoped(AccessKey::Fresh(2), scope),
                }]],
            };
            let built = s.build();
            let (outcome, rejection) = zone_fuzz_harness::run(built.input);
            let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
            let r = outcome.receipts.iter().find(|r| matches!(r.tx, TxIndex::Input(_)));
            println!("{scope:?} {call:?}: {:?} rejection {:?}", r.map(|r| r.outcome.clone()), rejection);
        }
    }
}


#[test]
#[ignore]
fn limit_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Extra, Fork, OwnerSet, Target, ZoneCall, ZoneOp};
    for (amount, period) in [(2u8, 0u8), (1, 2), (0, 0)] {
        let op = |extra| ZoneOp {
            from: Actor::Eoa(1),
            auth: Auth::Root,
            call: ZoneCall::Transfer(Target::Actor(Actor::Eoa(2))),
            extra,
        };
        let use_key = || op(Extra::UseKey(AccessKey::Fresh(0)));
        let s = Scenario {
            fork: Fork::T15,
            recover: false,
            initial: vec![
                OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                OwnerSet { owners: vec![(2, 1)], threshold: 1 },
            ],
            l1: vec![vec![], vec![], vec![], vec![]],
            zone: vec![
                vec![op(Extra::AuthorizeLimit(AccessKey::Fresh(2), amount, period)), use_key(), use_key()],
                vec![use_key()],
                vec![],
                vec![use_key(), use_key()],
            ],
        };
        let built = s.build();
        println!("{amount}/{period} expect {:?}", built.expect);
        let (outcome, rejection) = zone_fuzz_harness::run(built.input);
        let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
        for r in outcome.receipts.iter().filter(|r| matches!(r.tx, TxIndex::Input(_))) {
            println!("  {:?} {:?}", r.tx, r.outcome);
        }
        println!("  rejection {rejection:?} failures {:?}", outcome.invariant_failures);
    }
}


#[test]
#[ignore]
fn transfer_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Approvals, Extra, Fork, OwnerSet, Pick, Target, ZoneCall, ZoneOp};
    for (from, auth) in [(Actor::Eoa(1), Auth::Root), (Actor::Account(0), Auth::Quorum(Pick::Anchored, Approvals::Minimal))] {
        for to in [Actor::Eoa(2), Actor::Account(2), Actor::Eoa(1)] {
            for keyed in [false, true] {
                let op = |extra, call| ZoneOp { from, auth, call, extra };
                let tr = ZoneCall::Transfer(Target::Actor(to));
                let zone = if keyed {
                    vec![vec![op(Extra::Authorize(AccessKey::Fresh(2)), ZoneCall::SelfCall), op(Extra::UseKey(AccessKey::Fresh(0)), tr)]]
                } else {
                    vec![vec![op(Extra::None, tr)]]
                };
                let s = Scenario {
                    fork: Fork::T15,
                    recover: false,
                    initial: vec![
                        OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                        OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                        OwnerSet { owners: vec![(2, 1)], threshold: 1 },
                    ],
                    l1: vec![vec![]],
                    zone,
                };
                let built = s.build();
                let (outcome, _rejection) = zone_fuzz_harness::run(built.input);
                let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
                let rs: Vec<_> = outcome.receipts.iter().filter(|r| matches!(r.tx, TxIndex::Input(_))).map(|r| format!("{:?} {:?}", r.outcome, r.output)).collect();
                println!("{from:?} -> {to:?} keyed {keyed}: {rs:?}");
            }
        }
    }
}


#[test]
#[ignore]
fn limit_account_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Approvals, Extra, Fork, OwnerSet, Pick, Target, ZoneCall, ZoneOp};
    for (from, auth) in [(Actor::Eoa(1), Auth::Root), (Actor::Account(0), Auth::Quorum(Pick::Anchored, Approvals::Minimal)), (Actor::Account(1), Auth::Quorum(Pick::Anchored, Approvals::Minimal))] {
        for (fork, l1) in [(Fork::T15, vec![vec![]]), (Fork::T15, vec![vec![zone_fuzz_pbt::L1Op::Register(0), zone_fuzz_pbt::L1Op::Register(1)], vec![]])] {
            let op = |extra, call| ZoneOp { from, auth, call, extra };
            let tr = ZoneCall::Transfer(Target::Actor(Actor::Eoa(2)));
            let blocks = l1.len();
            let mut zone = vec![vec![]; blocks];
            zone[blocks - 1] = vec![op(Extra::AuthorizeLimit(AccessKey::Fresh(2), 3, 0), ZoneCall::SelfCall), op(Extra::UseKey(AccessKey::Fresh(0)), tr.clone()), op(Extra::AuthorizeLimit(AccessKey::Fresh(3), 3, 0), tr)];
            let s = Scenario {
                fork,
                recover: false,
                initial: vec![
                    OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                    OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                    OwnerSet { owners: vec![(2, 1)], threshold: 1 },
                ],
                l1,
                zone,
            };
            let built = s.build();
            let (outcome, _rejection) = zone_fuzz_harness::run(built.input);
            let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
            let rs: Vec<_> = outcome.receipts.iter().filter(|r| matches!(r.tx, TxIndex::Input(_))).map(|r| format!("{:?} {:?} gas {}", r.outcome, r.output, r.gas.tx_gas_used())).collect();
            println!("{from:?} registered {}: {rs:?}", blocks > 1);
        }
    }
}


#[test]
#[ignore]
fn limit_case_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Approvals, Extra, Fork, OwnerSet, Pick, Target, ZoneCall, ZoneOp};
    for amount in [3u8] {
    for fork in [Fork::T15, Fork::T15At(1), Fork::T14, Fork::T15At(0)] { let to = Actor::Eoa(2);
    for th in [3u8, 1] {
        let s = Scenario {
            fork,
            recover: false,
            initial: vec![
                OwnerSet { owners: vec![(1, 1), (0, 3)], threshold: th },
                OwnerSet { owners: vec![(1, 1)], threshold: 1 },
                OwnerSet { owners: vec![(4, 1), (1, 1)], threshold: 1 },
            ],
            l1: vec![vec![]],
            zone: vec![vec![
                ZoneOp { from: Actor::Account(0), auth: Auth::Quorum(Pick::Initial, Approvals::Minimal), call: ZoneCall::SelfCall, extra: Extra::AuthorizeLimit(AccessKey::Fresh(2), amount, 0) },
                ZoneOp { from: Actor::Account(0), auth: Auth::Quorum(Pick::Anchored, Approvals::Minimal), call: ZoneCall::Transfer(Target::Actor(to)), extra: Extra::UseKey(AccessKey::Fresh(2)) },
            ]],
        };
        let built = s.build();
        let (outcome, _rejection) = zone_fuzz_harness::run(built.input);
        let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
        let rs: Vec<_> = outcome.receipts.iter().filter(|r| matches!(r.tx, TxIndex::Input(_))).map(|r| format!("{:?} {:?} gas {}", r.outcome, r.output, r.gas.tx_gas_used())).collect();
        println!("amount {amount} fork {fork:?} threshold {th}: {rs:?}");
    }}}
}

#[test]
#[ignore]
fn org_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Approvals, Extra, Fork, OwnerSet, Pick, Target, ZoneCall, ZoneOp, Callee};
    let variants: Vec<(&str, Fork, Vec<ZoneOp>, Target)> = vec![
        ("cex", Fork::T15At(1), vec![ZoneOp { from: Actor::Eoa(1), auth: Auth::Root, call: ZoneCall::Batch { calls: vec![Callee::Target(Target::Identity), Callee::Zero, Callee::Virtual], listed: vec![], keys: 0 }, extra: Extra::None }], Target::Actor(Actor::Account(0))),
        ("noblock0", Fork::T15At(1), vec![], Target::Actor(Actor::Account(0))),
        ("identity-only", Fork::T15At(1), vec![ZoneOp { from: Actor::Eoa(1), auth: Auth::Root, call: ZoneCall::Batch { calls: vec![Callee::Target(Target::Identity)], listed: vec![], keys: 0 }, extra: Extra::None }], Target::Actor(Actor::Account(0))),
        ("zero-virtual", Fork::T15At(1), vec![ZoneOp { from: Actor::Eoa(1), auth: Auth::Root, call: ZoneCall::Batch { calls: vec![Callee::Zero, Callee::Virtual], listed: vec![], keys: 0 }, extra: Extra::None }], Target::Actor(Actor::Account(0))),
        ("selfcall", Fork::T15At(1), vec![ZoneOp { from: Actor::Eoa(1), auth: Auth::Root, call: ZoneCall::SelfCall, extra: Extra::None }], Target::Actor(Actor::Account(0))),
        ("cex-T15", Fork::T15, vec![ZoneOp { from: Actor::Eoa(1), auth: Auth::Root, call: ZoneCall::Batch { calls: vec![Callee::Target(Target::Identity), Callee::Zero, Callee::Virtual], listed: vec![], keys: 0 }, extra: Extra::None }], Target::Actor(Actor::Account(0))),
        ("cex-to-eoa2", Fork::T15At(1), vec![ZoneOp { from: Actor::Eoa(1), auth: Auth::Root, call: ZoneCall::Batch { calls: vec![Callee::Target(Target::Identity), Callee::Zero, Callee::Virtual], listed: vec![], keys: 0 }, extra: Extra::None }], Target::Actor(Actor::Eoa(2))),
    ];
    for (name, fork, block0, to) in variants {
        for limit in [true, false] {
        let s = Scenario {
            fork,
            recover: false,
            initial: vec![
                OwnerSet { owners: vec![(0, 1)], threshold: 1 },
                OwnerSet { owners: vec![(4, 2), (3, 1), (2, 255)], threshold: 1 },
                OwnerSet { owners: vec![(3, 1), (2, 1), (4, 1)], threshold: 1 },
            ],
            l1: vec![vec![], vec![]],
            zone: vec![block0.clone(), vec![
                ZoneOp { from: Actor::Account(2), auth: Auth::Quorum(Pick::Anchored, Approvals::Minimal), call: ZoneCall::Transfer(to), extra: if limit { Extra::AuthorizeLimit(AccessKey::Fresh(0), 3, 3) } else { Extra::None } },
            ]],
        };
        let built = s.build();
        let (outcome, _rejection) = zone_fuzz_harness::run(built.input);
        let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
        let rs: Vec<_> = outcome.receipts.iter().filter(|r| matches!(r.tx, TxIndex::Input(_))).map(|r| format!("{:?} {:?}", r.outcome, r.output)).collect();
        println!("{name} limit {limit}: {rs:?}");
    }}
}

#[test]
#[ignore]
fn empty_genesis_explore() {
    println!("empty accounts with storage: {:?}", zone_fuzz_pbt::empty_genesis_accounts_with_storage());
}

#[test]
#[ignore]
fn update_explore() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Extra, Fork, KeyRef, KeychainMethod, OwnerSet, ZoneCall, ZoneOp};
    let me = Actor::Eoa(0);
    let k = AccessKey::Fresh(0);
    let view = ZoneOp { from: me, auth: Auth::Root, call: ZoneCall::Keychain { account: me, own: true, key: KeyRef::Access(k), method: KeychainMethod::RemainingLimit }, extra: Extra::None };
    let s = Scenario {
        fork: Fork::T15,
        recover: false,
        initial: vec![OwnerSet { owners: vec![(1, 1)], threshold: 1 }; 3],
        l1: vec![vec![]],
        zone: vec![vec![
            ZoneOp { from: me, auth: Auth::Root, call: ZoneCall::SelfCall, extra: Extra::AuthorizeLimit(k, 2, 0) },
            view.clone(),
            ZoneOp { from: me, auth: Auth::Root, call: ZoneCall::UpdateLimit(k, 3), extra: Extra::None },
            view.clone(),
            ZoneOp { from: me, auth: Auth::Root, call: ZoneCall::UpdateLimit(AccessKey::Fresh(3), 1), extra: Extra::None },
            ZoneOp { from: me, auth: Auth::Root, call: ZoneCall::UpdateLimit(k, 1), extra: Extra::UseKey(k) },
            ZoneOp { from: me, auth: Auth::Root, call: ZoneCall::Revoke(k), extra: Extra::None },
            ZoneOp { from: me, auth: Auth::Root, call: ZoneCall::UpdateLimit(k, 1), extra: Extra::None },
        ]],
    };
    let built = s.build();
    let (outcome, _rejection) = zone_fuzz_harness::run(built.input);
    let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
    for r in outcome.receipts.iter().filter(|r| matches!(r.tx, TxIndex::Input(_))) { println!("{:?} {:?}", r.outcome, r.output); }
}

#[test]
#[ignore]
fn scope_manage_case() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Extra, Fork, OwnerSet, Scope, Target, ZoneCall, ZoneOp};
    let me = Actor::Eoa(0);
    let k0 = AccessKey::Fresh(0);
    let k1 = AccessKey::Fresh(1);
    let op = |call: ZoneCall, extra: Extra| ZoneOp { from: me, auth: Auth::Root, call, extra };
    let to = Target::Actor(Actor::Eoa(1));
    let ops = vec![
        op(ZoneCall::SelfCall, Extra::AuthorizeScoped(k0, Scope::Token)),
        op(ZoneCall::Approve(to), Extra::UseKey(k0)),
        op(ZoneCall::SetScope(k0, Scope::TokenTransfer), Extra::None),
        op(ZoneCall::Approve(to), Extra::UseKey(k0)),
        op(ZoneCall::Transfer(to), Extra::UseKey(k0)),
        op(ZoneCall::SetScope(k0, Scope::Own), Extra::None),
        op(ZoneCall::SelfCall, Extra::UseKey(k0)),
        op(ZoneCall::Transfer(to), Extra::UseKey(k0)),
        op(ZoneCall::RemoveScope(k0, false), Extra::None),
        op(ZoneCall::Transfer(to), Extra::UseKey(k0)),
        op(ZoneCall::SelfCall, Extra::UseKey(k0)),
        op(ZoneCall::RemoveScope(k0, true), Extra::None),
        op(ZoneCall::SelfCall, Extra::UseKey(k0)),
        op(ZoneCall::SelfCall, Extra::Authorize(k1)),
        op(ZoneCall::RemoveScope(k1, false), Extra::None),
        op(ZoneCall::Transfer(to), Extra::UseKey(k1)),
        op(ZoneCall::SetScope(k1, Scope::TokenTo(to)), Extra::None),
        op(ZoneCall::Transfer(to), Extra::UseKey(k1)),
        op(ZoneCall::Transfer(Target::Actor(Actor::Eoa(2))), Extra::UseKey(k1)),
        op(ZoneCall::SelfCall, Extra::UseKey(k1)),
    ];
    let s = Scenario {
        fork: Fork::T15,
        recover: false,
        initial: vec![OwnerSet { owners: vec![(1, 1)], threshold: 1 }; 3],
        l1: vec![vec![]; 20],
        zone: ops.into_iter().map(|o| vec![o]).collect(),
    };
    let built = s.build();
    for e in &built.expect { println!("block {} included {:?} outcome {:?}", e.block, e.included, e.outcome); }
    let (outcome, _r) = zone_fuzz_harness::run(built.input);
    let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
    for r in outcome.receipts.iter().filter(|r| matches!(r.tx, TxIndex::Input(_))) { println!("engine block {} {:?} {:?}", r.block_index, r.outcome, r.output); }
    println!("check: {:?}", run(&s));
}

#[test]
#[ignore]
fn scope_order_case() {
    use zone_fuzz_pbt::{AccessKey, Actor, Auth, Extra, Fork, KeychainMethod, KeyRef, OwnerSet, Scope, Target, ZoneCall, ZoneOp};
    let me = Actor::Eoa(0);
    let k0 = AccessKey::Fresh(0);
    let op = |call: ZoneCall, extra: Extra| ZoneOp { from: me, auth: Auth::Root, call, extra };
    let view = || op(ZoneCall::Keychain { account: me, own: true, key: KeyRef::Access(k0), method: KeychainMethod::AllowedCalls }, Extra::None);
    let to = Target::Actor(Actor::Eoa(1));
    let ops = vec![
        op(ZoneCall::SelfCall, Extra::AuthorizeScoped(k0, Scope::Own)),
        view(),
        op(ZoneCall::SetScope(k0, Scope::TokenTo(to)), Extra::None),
        view(),
        op(ZoneCall::SetScope(k0, Scope::OwnSelector), Extra::None),
        view(),
        op(ZoneCall::SetScope(k0, Scope::TokenTransfer), Extra::None),
        view(),
        op(ZoneCall::RemoveScope(k0, true), Extra::None),
        view(),
        op(ZoneCall::SetScope(k0, Scope::Own), Extra::None),
        view(),
        op(ZoneCall::RemoveScope(k0, false), Extra::None),
        view(),
    ];
    let s = Scenario {
        fork: Fork::T15,
        recover: false,
        initial: vec![OwnerSet { owners: vec![(1, 1)], threshold: 1 }; 3],
        l1: vec![vec![]; 20],
        zone: ops.into_iter().map(|o| vec![o]).collect(),
    };
    let built = s.build();
    for e in &built.expect { println!("block {} included {:?} outcome {:?}", e.block, e.included, e.outcome); }
    let (outcome, _r) = zone_fuzz_harness::run(built.input);
    let TempoHarnessOutcome::Blockchain(outcome) = outcome else { panic!() };
    for r in outcome.receipts.iter().filter(|r| matches!(r.tx, TxIndex::Input(_))) { println!("engine block {} {:?} {:?}", r.block_index, r.outcome, r.output); }
    println!("check: {:?}", run(&s));
}

/// Replaying a scenario's zone blocks against the Tempo state recorded at each block, as a zone
/// corpus records it, runs as against the Tempo chain itself.
#[test]
fn recorded_l1_replays_chain() {
    use zone_fuzz_harness::{L1Input, ZoneHarnessInput};
    let config = Config::default().tests(200).name("recorded_l1_replays_chain");
    let generator = gen_scenario.with_shrink(shrink_scenario);
    check(&config, generator, |s: Scenario| {
        let built = s.build();
        let zone = built.input.input.clone();
        let blocks = zone_fuzz_pbt::recorded_l1(&built);
        let (chain, chain_rejection) = zone_fuzz_harness::run(built.input);
        let (recorded, recorded_rejection) = zone_fuzz_harness::run(ZoneHarnessInput {
            l1: L1Input::Recorded(blocks),
            input: zone,
        });
        if chain_rejection.is_some() || recorded_rejection.is_some() {
            if format!("{chain_rejection:?}") != format!("{recorded_rejection:?}") {
                ephyra::signature("rejection differs");
                return Err(format!("rejections differ: chain {chain_rejection:?}, recorded {recorded_rejection:?}"));
            }
            return Ok(());
        }
        let (TempoHarnessOutcome::Blockchain(chain), TempoHarnessOutcome::Blockchain(recorded)) = (chain, recorded) else {
            return Err("not blockchain outcomes".into());
        };
        let ran = chain.receipts.iter().map(|r| r.block_index).max();
        let pick = |o: &tempo_fuzz_types::TempoExecutionOutcome| -> Vec<String> {
            o.receipts
                .iter()
                .filter(|r| ran.is_some_and(|ran| r.block_index <= ran))
                // advanceTempo carries the imported header, which a replay makes up.
                .filter(|r| matches!(r.tx, TxIndex::Input(_)))
                .map(|r| format!("{r:?}"))
                .collect()
        };
        let (a, b) = (pick(&chain), pick(&recorded));
        if a != b {
            ephyra::signature("receipts differ");
            let at = a.iter().zip(&b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()));
            return Err(format!(
                "receipts differ at {at} ({} vs {}):\nchain    {:?}\nrecorded {:?}",
                a.len(),
                b.len(),
                a.get(at),
                b.get(at)
            ));
        }
        let ids = |o: &tempo_fuzz_types::TempoExecutionOutcome| -> Vec<String> {
            o.invariant_failures.iter().map(|f| format!("{} {}", f.violation.id, f.violation.detail)).collect()
        };
        if ids(&chain) != ids(&recorded) {
            ephyra::signature("invariant failures differ");
            return Err(format!("invariant failures differ: chain {:?} recorded {:?}", ids(&chain), ids(&recorded)));
        }
        Ok(())
    })
    .assert_passed();
}
