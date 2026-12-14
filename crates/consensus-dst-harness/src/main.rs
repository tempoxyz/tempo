//! Replay raw executor scenarios without enabling real-time pacing.

use std::{env, fs, io, path::PathBuf, process::ExitCode};

use tempo_consensus::dst::executor;

#[cfg(test)]
mod tests;

fn main() -> io::Result<ExitCode> {
    let paths = env::args_os().skip(1).map(PathBuf::from);
    if paths.len() == 0 {
        eprintln!("usage: tempo-consensus-dst-harness INPUT...");
        return Ok(ExitCode::FAILURE);
    }
    let mut status = ExitCode::SUCCESS;
    for path in paths {
        let input = fs::read(&path)?;
        let report = executor::run(&input);
        println!("{}: {report:?}", path.display());
        if !report.violations.is_empty() {
            status = ExitCode::FAILURE;
        }
    }
    Ok(status)
}
