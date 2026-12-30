//! The program: starts the nodes, tells the story when somebody presses a button, and cleans up.

use std::{
    any::Any,
    env, fs,
    future::pending,
    io::{self, Write as _},
    panic::AssertUnwindSafe,
    path::PathBuf,
    process::{self, ExitCode},
    sync::Arc,
};

use clap::Parser;
use eyre::{Result, WrapErr as _, eyre};
use futures::FutureExt as _;
use tokio::{
    net::TcpListener,
    select,
    signal::{
        ctrl_c,
        unix::{SignalKind, signal},
    },
    sync::{Notify, mpsc},
};

use crate::{
    board::Board,
    cast::Cast,
    collect::{Collector, first_view},
    demo::Demo,
    nodes::{Nodes, Programs, dev_key},
    server::{Button, router},
    state::{Step, View},
    steps,
    story::StepId,
};

/// Tells the story of TIP-1126: a stock and a deposit token on Tempo and in a private zone.
#[derive(Debug, Parser)]
#[command(name = "tempo-zone-demo")]
pub struct Options {
    /// Port of the page.
    #[arg(long, default_value_t = 8126)]
    port: u16,

    /// Folder for data and logs. Every run gets a numbered folder of its own in it. Without this
    /// they are in the system's folder for temporary files.
    #[arg(long, value_name = "FOLDER")]
    run_dir: Option<PathBuf>,

    /// Leave data and logs behind.
    #[arg(long)]
    keep: bool,

    /// Run every step at once, print every check and exit. There is no page then.
    #[arg(long)]
    run_all: bool,

    /// The program `tempo`. Without this it is the one next to this program.
    #[arg(long, value_name = "FILE")]
    tempo: Option<PathBuf>,

    /// The program `tempo-zone`. Without this it is the one next to this program.
    #[arg(long, value_name = "FILE")]
    tempo_zone: Option<PathBuf>,
}

/// Runs the demo as `options` say, until it is done or somebody stops it.
pub async fn run(options: Options) -> Result<ExitCode> {
    let own = env::current_exe().wrap_err("can't find this program's own folder")?;
    let app = App {
        programs: Programs {
            tempo: options
                .tempo
                .clone()
                .unwrap_or_else(|| own.with_file_name("tempo")),
            zone: options
                .tempo_zone
                .clone()
                .unwrap_or_else(|| own.with_file_name("tempo-zone")),
        },
        folder: options
            .run_dir
            .clone()
            .unwrap_or_else(|| env::temp_dir().join(format!("tempo-zone-demo-{}", process::id()))),
        board: Arc::new(Board::new(view()?)),
        options,
    };
    if app.options.run_all {
        app.run_all().await
    } else {
        app.serve().await
    }
}

struct App {
    options: Options,
    programs: Programs,
    /// Every run gets a numbered folder in it.
    folder: PathBuf,
    board: Arc<Board>,
}

impl App {
    /// Runs every step without a page. Succeeds only if every check did.
    async fn run_all(&self) -> Result<ExitCode> {
        let mut nodes = self.new_nodes()?;
        let (result, stopped) = select! {
            result = self.play(&mut nodes, None) => (result, false),
            result = stop_signal() => (result.and(Err(eyre!("stopped"))), true),
        };
        // Whoever stops it, maybe by closing the terminal, does not look for what went wrong.
        let keep = self.options.keep || (result.is_err() && !stopped);
        self.clean_up(nodes, keep).await;
        let checks = self
            .board
            .document()
            .steps
            .iter()
            .map(|step| step.checks.len())
            .sum::<usize>();
        Ok(match result {
            Ok(()) => {
                println!("\nAll {checks} checks passed.");
                ExitCode::SUCCESS
            }
            Err(error) => {
                println!("\nFAILED: {error:#}");
                ExitCode::FAILURE
            }
        })
    }

    /// Serves the page and runs what its buttons ask for.
    async fn serve(&self) -> Result<ExitCode> {
        let port = self.options.port;
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .wrap_err_with(|| format!("can't listen on port {port}, try another --port"))?;
        let (press, mut pressed) = mpsc::channel(1);
        let reset = Arc::new(Notify::new());
        let router = router(self.board.clone(), press, reset.clone(), port);
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        println!("The demo is at http://127.0.0.1:{port}. Ctrl-C ends it.");

        let stop = stop_signal();
        tokio::pin!(stop);
        loop {
            let mut nodes = self.new_nodes()?;
            let play = async {
                if let Err(error) = self.play(&mut nodes, Some(&mut pressed)).await {
                    let error = format!("{error:#}");
                    eprintln!("{error}");
                    self.board.fail(error);
                }
                // The page shows how it ended, and the logs stay, until somebody has seen enough.
                pending::<()>().await;
            };
            let stopped = select! {
                () = play => None,
                () = reset.notified() => None,
                result = &mut stop => Some(result),
            };
            if stopped.is_none() {
                // Shows at once that the old story is over, and forgets what was asked for in it.
                self.board.restart(view()?);
                while pressed.try_recv().is_ok() {}
            }
            self.clean_up(nodes, self.options.keep).await;
            if let Some(result) = stopped {
                server.abort();
                return result.map(|()| ExitCode::SUCCESS);
            }
        }
    }

    /// Starts the chains and runs steps on them: those that `pressed` asks for, or all of them.
    /// Ends when one of the programs or, without a page, a step fails. A panic counts as a failure.
    async fn play(
        &self,
        nodes: &mut Nodes,
        pressed: Option<&mut mpsc::Receiver<Button>>,
    ) -> Result<()> {
        let board = &*self.board;
        let work = async {
            let endpoints = nodes
                .start_chains(&self.programs, |text| board.say(text))
                .await?;
            let demo = Demo::connect(endpoints).await?;
            let has_page = pressed.is_some();
            let collector = Collector::new(&demo, board);
            let story = async {
                let run = async |step| {
                    let finish = async || {
                        if has_page {
                            // Whoever sees that a step is over also sees all that it changed.
                            collector.round().await;
                        }
                    };
                    steps::run(&demo, board, step, finish).await
                };
                let Some(pressed) = pressed else {
                    while let Some(step) = board.next_step() {
                        let result = run(step).await;
                        print_step(&board.document().steps[step as usize]);
                        result?;
                    }
                    return Ok(());
                };
                run(StepId::Start).await?;
                while let Some(button) = pressed.recv().await {
                    while let Some(step) = board.next_step() {
                        if run(step).await.is_err() || button == Button::Next {
                            break;
                        }
                    }
                }
                Ok(())
            };
            select! {
                never = collector.run(), if has_page => match never {},
                error = nodes.ended() => Err(error),
                result = story => result,
            }
        };
        AssertUnwindSafe(work)
            .catch_unwind()
            .await
            .unwrap_or_else(|panic| Err(eyre!("this is a bug: {}", panic_message(&*panic))))
    }

    fn new_nodes(&self) -> Result<Nodes> {
        let mut number = 1;
        loop {
            let folder = self.folder.join(number.to_string());
            if !folder.exists() {
                return Nodes::new(folder);
            }
            number += 1;
        }
    }

    /// Stops the programs and removes what they wrote, unless `keep` says otherwise.
    async fn clean_up(&self, nodes: Nodes, keep: bool) {
        let folder = nodes.folder().to_owned();
        nodes.stop().await;
        if keep {
            // Not among the checks, which may go somewhere else.
            let told = writeln!(io::stderr(), "Data and logs are in {}.", folder.display());
            // A failure can come from a closed terminal. Nobody would ever find the folder then.
            if self.options.keep || told.is_ok() {
                return;
            }
        }
        if let Err(error) = fs::remove_dir_all(&folder) {
            eprintln!("can't remove {}: {error}", folder.display());
        } else if self.options.run_dir.is_none() {
            // The folder around it is this program's own. It stays if a kept run is in it.
            fs::remove_dir(&self.folder).ok();
        }
    }
}

/// What the page shows until the chains answer.
fn view() -> Result<View> {
    Ok(first_view(&Cast::new(dev_key()?)?))
}

/// Waits until somebody wants the program to end.
async fn stop_signal() -> Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hang_up = signal(SignalKind::hangup())?;
    select! {
        result = ctrl_c() => result?,
        _ = terminate.recv() => {}
        _ = hang_up.recv() => {}
    }
    Ok(())
}

/// Prints the checks of `step` as a table.
fn print_step(step: &Step) {
    println!("\n{}", step.title);
    for check in &step.checks {
        let (place, what) = (check.place.id(), &check.what);
        if check.ok {
            println!("  ok      {place:<6} {what:<52} {}", check.actual);
        } else {
            let (expected, actual) = (&check.expected, &check.actual);
            println!("  FAILED  {place:<6} {what:<52} expected {expected}, got {actual}");
        }
    }
}

fn panic_message(panic: &(dyn Any + Send)) -> &str {
    let text = panic.downcast_ref::<&str>().copied();
    text.or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("panic")
}
