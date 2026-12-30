//! How the demo ends, and what is left then.

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    sys::signal::{Signal, kill},
    unistd::{Pid, getpgid},
};
use tempfile::TempDir;
use test_case::test_case;

/// Stands in for `tempo`: writes down its process id and never has a block.
const FAKE_TEMPO: &str = r#"#!/bin/sh
echo $$ > "$0.new"
mv "$0.new" "$0.pid"
exec sleep 600
"#;

#[test]
fn a_killed_demo_takes_its_nodes_with_it() {
    let folder = tempfile::tempdir().unwrap();
    let (mut demo, node) = start(&folder);
    demo.kill().unwrap();
    demo.wait().unwrap();
    wait_until("the node has ended", || {
        kill(node, None) == Err(Errno::ESRCH)
    });
}

/// There may be nobody left to read where the data is, so there must not be any.
#[test_case(Signal::SIGHUP)]
#[test_case(Signal::SIGTERM)]
fn a_stopped_run_leaves_nothing(signal: Signal) {
    let folder = tempfile::tempdir().unwrap();
    let (mut demo, node) = start(&folder);
    // As with a closed terminal, nobody listens any more.
    drop(demo.stdout.take());
    drop(demo.stderr.take());
    kill(Pid::from_raw(demo.id() as i32), signal).unwrap();
    demo.wait().unwrap();
    assert_eq!(kill(node, None), Err(Errno::ESRCH));
    assert_eq!(fs::read_dir(runs(&folder)).unwrap().count(), 0);
}

/// A terminal sends Ctrl-C to the whole group of the demo. A node that ends of it as well can look
/// like a failed run.
#[test]
fn a_terminal_reaches_only_the_demo() {
    let folder = tempfile::tempdir().unwrap();
    let (mut demo, node) = start(&folder);
    let id = Pid::from_raw(demo.id() as i32);
    let groups = [id, node].map(|id| getpgid(Some(id)).unwrap());
    kill(id, Signal::SIGTERM).unwrap();
    demo.wait().unwrap();
    assert_ne!(groups[0], groups[1]);
}

#[test]
fn a_failed_run_names_its_folder_even_if_nobody_reads_the_checks() {
    let folder = tempfile::tempdir().unwrap();
    let mut demo = run_all(&folder, Path::new("/usr/bin/false"));
    // As `head` does.
    drop(demo.stdout.take());
    let output = demo.wait_with_output().unwrap();
    let error = String::from_utf8(output.stderr).unwrap();
    let kept = runs(&folder).join("1");
    let expected = format!("Data and logs are in {}.", kept.display());
    assert_eq!(error.lines().next(), Some(expected.as_str()));
    assert!(kept.exists());
}

#[test]
fn a_failed_run_leaves_nothing_if_nobody_can_read_where_it_is() {
    let folder = tempfile::tempdir().unwrap();
    let mut demo = run_all(&folder, Path::new("/usr/bin/false"));
    // A closed terminal takes nothing any more, even before the signal comes.
    drop(demo.stdout.take());
    drop(demo.stderr.take());
    demo.wait().unwrap();
    assert_eq!(fs::read_dir(runs(&folder)).unwrap().count(), 0);
}

/// Starts every step of the demo at once and waits until its first program runs.
fn start(folder: &TempDir) -> (Child, Pid) {
    let tempo = folder.path().join("tempo");
    fs::write(&tempo, FAKE_TEMPO).unwrap();
    fs::set_permissions(&tempo, fs::Permissions::from_mode(0o755)).unwrap();
    let demo = run_all(folder, &tempo);
    let file = folder.path().join("tempo.pid");
    wait_until("the node runs", || file.exists());
    let id = fs::read_to_string(file).unwrap();
    (demo, Pid::from_raw(id.trim().parse().unwrap()))
}

/// Starts every step of the demo with the program `tempo`.
fn run_all(folder: &TempDir, tempo: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_tempo-zone-demo"))
        .args(["--run-all", "--tempo"])
        .arg(tempo)
        .arg("--run-dir")
        .arg(runs(folder))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn runs(folder: &TempDir) -> PathBuf {
    folder.path().join("runs")
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(20), "never: {what}");
        sleep(Duration::from_millis(50));
    }
}
