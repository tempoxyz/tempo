//! The programs of one run: a Tempo node and the private zone's node.

use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use alloy::{
    primitives::Address,
    providers::{Provider as _, ProviderBuilder},
    signers::local::PrivateKeySigner,
};
use eyre::{OptionExt as _, Result, WrapErr as _, bail, eyre};
use futures::future::join_all;
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use reqwest::{Url, header::HeaderMap};
use serde::Deserialize;
use tempo_contracts::precompiles::{ITIP403Registry, PATH_USD_ADDRESS, TIP403_REGISTRY_ADDRESS};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

use crate::{
    demo::{Endpoints, TEMPO_MAX_FEE},
    wallet::{Wallet, call, poll_until},
};

/// Public first key of Anvil. It has money on every local Tempo node and runs the private zone here.
const DEV_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// How long a node may take to start.
const START_TIME: Duration = Duration::from_secs(120);

/// How long a program may take to end after it was asked to.
const END_TIME: Duration = Duration::from_secs(10);

/// Pause between two looks at whether everything still runs.
const LOOK_INTERVAL: Duration = Duration::from_millis(500);

/// The node programs.
#[derive(Debug, Clone)]
pub struct Programs {
    /// The program `tempo`.
    pub tempo: PathBuf,
    /// The program `tempo-zone`.
    pub zone: PathBuf,
}

/// Programs that run until this is dropped.
#[derive(Debug)]
pub struct Nodes {
    folder: PathBuf,
    running: Vec<Node>,
}

#[derive(Debug)]
struct Node {
    name: &'static str,
    child: Child,
    /// Ends `child` if this program is killed.
    guard: Child,
    log: PathBuf,
}

/// What `tempo-zone dev` writes down about the zone it made.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZoneFile {
    zone_id: u32,
    portal: Address,
}

impl Nodes {
    /// Creates the folder all programs write into.
    pub fn new(folder: PathBuf) -> Result<Self> {
        fs::create_dir_all(&folder)
            .wrap_err_with(|| format!("can't create {}", folder.display()))?;
        Ok(Self {
            folder,
            running: Vec::new(),
        })
    }

    /// The folder all programs write into.
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Starts a Tempo node and a private zone on it. `say` gets a sentence about each of them.
    pub async fn start_chains(
        &mut self,
        programs: &Programs,
        say: impl Fn(&str),
    ) -> Result<Endpoints> {
        say("Starting Tempo");
        // The zone takes the two ports after its first one by itself.
        let (_reserved, [http, ws, public, _ws, _p2p, private]) = free_ports().await?;
        let tempo = local_url(http)?;
        self.spawn(
            "Tempo",
            Command::new(&programs.tempo)
                .args([
                    "node",
                    "--dev",
                    "--dev.block-time",
                    "250ms",
                    "--dev.finality-depth",
                    "1",
                ])
                .args([
                    "--builder.gaslimit",
                    "3000000000",
                    "--tempo.bootnodes-endpoint",
                    "none",
                ])
                .args(["--disable-discovery", "--no-persist-peers", "--ipcdisable"])
                // Any port will do for peers that never come. The usual one may be another node's.
                .args(["--addr", "127.0.0.1", "--port", "0"])
                .args([
                    "--disable-auth-server",
                    "--http",
                    "--http.addr",
                    "127.0.0.1",
                ])
                .args([
                    "--http.api",
                    "all",
                    "--ws",
                    "--ws.addr",
                    "127.0.0.1",
                    "--ws.api",
                    "all",
                ])
                .args([
                    "--http.port",
                    &http.to_string(),
                    "--ws.port",
                    &ws.to_string(),
                ])
                .arg("--datadir")
                .arg(self.folder.join("tempo"))
                .arg("--log.file.directory")
                .arg(self.folder.join("logs")),
        )?;
        self.wait_until("Tempo has a block", async || has_block(&tempo).await)
            .await?;
        register_fee_token_policy(&tempo).await?;

        say("Starting the private zone");
        let (zone, zone_private) = (local_url(public)?, local_url(private)?);
        let data = self.folder.join("zone");
        self.spawn(
            "The private zone",
            Command::new(&programs.zone)
                .args(["dev", "--l1.rpc-url", &format!("ws://127.0.0.1:{ws}")])
                .args([
                    "--http.addr",
                    "127.0.0.1",
                    "--http.port",
                    &public.to_string(),
                ])
                .args(["--redacted-rpc.port", &private.to_string(), "--datadir"])
                .arg(&data)
                .args(["--", "--zone.batch-interval-blocks", "8", "--ipcdisable"])
                .args(["--withdrawal-poll-interval-secs", "1"]),
        )?;
        self.wait_until("the private zone has a block", async || {
            has_block(&zone).await && TcpStream::connect(("127.0.0.1", private)).await.is_ok()
        })
        .await?;
        let file = fs::read(data.join("zone.json")).wrap_err("no file about the private zone")?;
        let ZoneFile { zone_id, portal } = serde_json::from_slice(&file)?;

        Ok(Endpoints {
            tempo,
            zone,
            zone_private,
            portal,
            zone_id,
            operator: dev_key()?,
        })
    }

    /// Starts one more program that ends with the others. `name` is for people.
    fn spawn(&mut self, name: &'static str, command: &mut Command) -> Result<()> {
        let mut file = name.to_lowercase().replace(' ', "-");
        file.push_str(".log");
        let log = self.folder.join(file);
        let output = File::create(&log)?;
        let child = command
            // A terminal sends Ctrl-C to its whole group. Only this program should get it, and end
            // the others in their order.
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(output.try_clone()?)
            .stderr(output)
            .kill_on_drop(true)
            .spawn()
            .wrap_err_with(|| {
                format!("can't start {}", command.as_std().get_program().display())
            })?;
        let guard = guard(&child)?;
        self.running.push(Node {
            name,
            child,
            guard,
            log,
        });
        Ok(())
    }

    /// Waits until `ready` says yes. Ends early when one of the programs does.
    async fn wait_until(&mut self, what: &str, mut ready: impl AsyncFnMut() -> bool) -> Result<()> {
        poll_until(what, START_TIME, async || {
            self.check()?;
            Ok(ready().await.then_some(()))
        })
        .await
    }

    /// Waits until one of the programs has ended, which none of them should, and says which one.
    pub async fn ended(&mut self) -> eyre::Report {
        loop {
            if let Err(error) = self.check() {
                return error;
            }
            sleep(LOOK_INTERVAL).await;
        }
    }

    /// Ends all programs, the last one first, and waits until they are gone.
    pub async fn stop(self) {
        for mut node in self.running.into_iter().rev() {
            if let Err(error) = end(&mut node.child).await {
                eprintln!("can't stop {}: {error}", node.name);
            }
        }
    }

    /// Fails if one of the programs has ended.
    fn check(&mut self) -> Result<()> {
        for node in &mut self.running {
            if let Some(status) = node.child.try_wait()? {
                // Its process id is free for another program now.
                node.guard.start_kill()?;
                bail!(
                    "{} has ended with {status}, see {}",
                    node.name,
                    node.log.display()
                );
            }
        }
        Ok(())
    }
}

/// Starts a shell that asks `child` to end once this program is gone. Nothing can react to a
/// `kill -9`, but it closes the pipe that the shell reads.
fn guard(child: &Child) -> Result<Child> {
    let id = child.id().ok_or_eyre("the program has no process id")?;
    Command::new("sh")
        .args(["-c", "read -r _; kill \"$0\"", &id.to_string()])
        // Out of reach of what a terminal sends to this program.
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .wrap_err("can't start sh")
}

/// Asks `child` to end, and kills it if that takes too long.
async fn end(child: &mut Child) -> Result<()> {
    let Some(id) = child.id() else {
        // It has ended already.
        return Ok(());
    };
    kill(Pid::from_raw(id as i32), Signal::SIGTERM)?;
    if let Ok(status) = timeout(END_TIME, child.wait()).await {
        status?;
        return Ok(());
    }
    child.kill().await?;
    Ok(())
}

/// The key that runs the private zone and has money on Tempo.
pub fn dev_key() -> Result<PrivateKeySigner> {
    Ok(DEV_KEY.parse()?)
}

/// Records the transfer policy of pathUSD in the registry, where a new zone needs it. The genesis
/// of a local node has it only in the token itself.
async fn register_fee_token_policy(tempo: &Url) -> Result<()> {
    let wallet = Wallet::connect(tempo.clone(), HeaderMap::new(), dev_key()?, TEMPO_MAX_FEE)?;
    let migrate = ITIP403Registry::migrateTransferPolicyIdsCall {
        tokens: vec![PATH_USD_ADDRESS],
    };
    wallet
        .send(vec![call(TIP403_REGISTRY_ADDRESS, migrate)])
        .await?;
    Ok(())
}

fn local_url(port: u16) -> Result<Url> {
    Ok(format!("http://127.0.0.1:{port}").parse()?)
}

/// Whether the node at `url` answers and has more than its genesis block.
async fn has_block(url: &Url) -> bool {
    let provider = ProviderBuilder::new().connect_http(url.clone());
    provider
        .get_block_number()
        .await
        .is_ok_and(|number| number > 0)
}

/// Finds six neighbouring ports that nothing listens on.
///
/// The programs take them only a while later. Until then, the listener on the port before them
/// keeps other demos away. The ports are below those the system picks for whoever asks for any.
async fn free_ports() -> Result<(TcpListener, [u16; 6])> {
    for first in (20_000..32_000).step_by(7) {
        let Ok(reserved) = TcpListener::bind(("127.0.0.1", first)).await else {
            continue;
        };
        let ports = std::array::from_fn(|offset| first + 1 + offset as u16);
        // Asks instead of trying to listen, which can work next to a program that listens on all
        // addresses.
        let answers = ports.map(|port| TcpStream::connect(("127.0.0.1", port)));
        if join_all(answers).await.iter().all(Result::is_err) {
            return Ok((reserved, ports));
        }
    }
    Err(eyre!("found no six neighbouring free ports"))
}
