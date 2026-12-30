//! What the demo has done so far: written by the steps, read by the server.

use std::time::{SystemTime, UNIX_EPOCH};

use alloy::primitives::B256;
use eyre::{Result, eyre};
use parking_lot::Mutex;

use crate::{
    state::{Check, Document, Event, Phase, Place, Status, Step, View},
    story::StepId,
};

/// The state document and the event log, shared by everything in the demo.
#[derive(Debug)]
pub struct Board {
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    document: Document,
    events: Vec<Event>,
    finished: [Finished; StepId::ALL.len()],
}

/// What an attempt of a step leaves to the next one.
#[derive(Debug, Clone, Copy, Default)]
struct Finished {
    /// Parts that are done and must not run again.
    parts: usize,
    /// Checks these parts made.
    checks: usize,
}

impl Inner {
    fn new(view: View) -> Self {
        let steps = StepId::ALL
            .into_iter()
            .map(|id| Step {
                id,
                title: id.title(),
                status: Status::Todo,
                text: id.text(),
                checks: Vec::new(),
                error: None,
            })
            .collect();
        Self {
            document: Document {
                version: 1,
                phase: Phase::Starting,
                message: "Starting".to_string(),
                view,
                before: None,
                steps,
            },
            events: Vec::new(),
            finished: Default::default(),
        }
    }

    fn next_step(&self) -> Option<StepId> {
        self.document
            .steps
            .iter()
            .find(|step| matches!(step.status, Status::Todo | Status::Failed))
            .map(|step| step.id)
    }
}

impl Board {
    /// Creates the board of a demo that has not done anything. `view` is shown until the chains
    /// answer.
    pub fn new(view: View) -> Self {
        Self {
            inner: Mutex::new(Inner::new(view)),
        }
    }

    /// Forgets everything. The version starts again, which tells the page that this is a new run.
    pub fn restart(&self, view: View) {
        *self.inner.lock() = Inner::new(view);
    }

    /// The current document.
    pub fn document(&self) -> Document {
        self.inner.lock().document.clone()
    }

    /// Everything that happened so far, oldest first.
    pub fn events(&self) -> Vec<Event> {
        self.inner.lock().events.clone()
    }

    /// Says what happens now.
    pub fn say(&self, message: impl Into<String>) {
        self.change(|document| document.message = message.into());
    }

    /// Replaces what the chains answered. Nothing changes when the answers are the same.
    pub fn publish(&self, update: impl FnOnce(&mut View)) {
        let mut inner = self.inner.lock();
        let mut view = inner.document.view.clone();
        update(&mut view);
        if view != inner.document.view {
            inner.document.view = view;
            inner.document.version += 1;
        }
    }

    /// Stops the demo, and the step that runs, with an error that only a reset clears.
    pub fn fail(&self, message: impl Into<String>) {
        let message = message.into();
        self.change(|document| {
            let mut steps = document.steps.iter_mut();
            if let Some(step) = steps.find(|step| step.status == Status::Running) {
                step.status = Status::Failed;
                step.error = Some(message.clone());
            }
            document.phase = Phase::Failed;
            document.message = message;
        });
    }

    /// Reserves the next step. Returns whether there is one and nothing else runs.
    pub fn try_reserve(&self) -> bool {
        let mut inner = self.inner.lock();
        let free = inner.document.phase == Phase::Ready && inner.next_step().is_some();
        if free {
            inner.document.phase = Phase::Running;
            inner.document.version += 1;
        }
        free
    }

    /// The first step that is not done.
    pub fn next_step(&self) -> Option<StepId> {
        self.inner.lock().next_step()
    }

    /// Marks `step` as running and returns the journal for it. Checks of parts that an earlier
    /// attempt finished stay.
    pub fn begin(&self, step: StepId) -> Journal<'_> {
        let mut inner = self.inner.lock();
        let kept = inner.finished[step as usize].checks;
        let document = &mut inner.document;
        if step != StepId::Start {
            document.phase = Phase::Running;
        }
        document.message = step.title().to_string();
        let entry = &mut document.steps[step as usize];
        if entry.status == Status::Todo {
            document.before = Some(document.view.clone());
        }
        entry.status = Status::Running;
        entry.error = None;
        entry.checks.truncate(kept);
        document.version += 1;
        Journal {
            board: self,
            step,
            part: 0,
        }
    }

    /// Writes down how `step` ended. The demo goes on in every case except when the first step
    /// failed: without it nothing else can run.
    pub fn end(&self, step: StepId, outcome: &Result<()>) {
        self.change(|document| {
            let entry = &mut document.steps[step as usize];
            match outcome {
                Ok(()) => {
                    entry.status = Status::Done;
                    document.phase = Phase::Ready;
                    document.message = "Ready".to_string();
                }
                Err(error) => {
                    let error = format!("{error:#}");
                    entry.status = Status::Failed;
                    entry.error = Some(error.clone());
                    (document.phase, document.message) = match step {
                        StepId::Start => (Phase::Failed, error),
                        _ => (Phase::Ready, "Ready".to_string()),
                    };
                }
            }
        });
    }

    fn change(&self, change: impl FnOnce(&mut Document)) {
        let mut inner = self.inner.lock();
        change(&mut inner.document);
        inner.document.version += 1;
    }

    fn finish_part(&self, step: StepId) {
        let mut inner = self.inner.lock();
        let checks = inner.document.steps[step as usize].checks.len();
        let finished = &mut inner.finished[step as usize];
        finished.parts += 1;
        finished.checks = checks;
    }
}

/// Something somebody does, in words.
#[derive(Debug, Clone)]
pub struct Deed {
    /// Where it happens.
    pub place: Place,
    /// Who does it.
    pub who: String,
    /// What it is, as a sentence without its subject.
    pub what: String,
    /// The call behind it.
    pub call: String,
}

/// Writes one attempt of a step onto the board.
#[derive(Debug)]
pub struct Journal<'a> {
    board: &'a Board,
    step: StepId,
    /// Position of the next part in the step.
    part: usize,
}

impl Journal<'_> {
    /// Runs one part of the step, unless an earlier attempt finished it.
    ///
    /// A part is finished when it returns without an error and all its checks passed. So a part
    /// that sends a transaction must not do anything that can fail after it.
    pub async fn part(&mut self, work: impl AsyncFnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let part = self.part;
        self.part += 1;
        if part < self.board.inner.lock().finished[self.step as usize].parts {
            return Ok(());
        }
        work(self).await?;
        self.passed()?;
        self.board.finish_part(self.step);
        Ok(())
    }

    /// Fails if a check of this part did. The next attempt runs the whole part again, so nothing may
    /// be sent after that.
    pub fn passed(&self) -> Result<()> {
        let inner = self.board.inner.lock();
        let step = self.step as usize;
        let checks = &inner.document.steps[step].checks[inner.finished[step].checks..];
        if let Some(wrong) = checks.iter().find(|check| !check.ok) {
            return Err(eyre!(
                "{}: expected {}, got {}",
                wrong.what,
                wrong.expected,
                wrong.actual
            ));
        }
        Ok(())
    }

    /// Compares what a chain said with what it should say. The part goes on either way, but only up
    /// to its transaction.
    pub fn check(
        &self,
        place: Place,
        what: impl Into<String>,
        expected: impl Into<String>,
        actual: impl Into<String>,
    ) {
        let (expected, actual) = (expected.into(), actual.into());
        let check = Check {
            place,
            what: what.into(),
            ok: expected == actual,
            expected,
            actual,
        };
        self.board
            .change(|document| document.steps[self.step as usize].checks.push(check));
    }

    /// Writes `deed` into the event log.
    pub fn record(&self, deed: Deed, tx: Option<B256>, ok: bool) {
        let mut inner = self.board.inner.lock();
        let event = Event {
            seq: inner.events.len() as u64 + 1,
            at: unix_now(),
            step: self.step,
            place: deed.place,
            who: deed.who,
            what: deed.what,
            call: deed.call,
            tx,
            ok,
        };
        inner.events.push(event);
        // The page asks for the events when the version changes.
        inner.document.version += 1;
    }

    /// Says what happens now.
    pub fn say(&self, message: impl Into<String>) {
        self.board.say(message);
    }
}

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cast::Cast, collect::first_view};
    use alloy::signers::local::PrivateKeySigner;

    fn board() -> Result<Board> {
        let cast = Cast::new(PrivateKeySigner::random())?;
        Ok(Board::new(first_view(&cast)))
    }

    #[test]
    fn steps_run_one_after_the_other() -> Result<()> {
        let board = board()?;
        for step in StepId::ALL {
            assert_eq!(board.next_step(), Some(step));
            board.begin(step);
            assert!(!board.try_reserve());
            board.end(step, &Ok(()));
        }
        assert_eq!(board.next_step(), None);
        assert!(!board.try_reserve());
        Ok(())
    }

    #[test]
    fn nothing_runs_after_a_failed_start() -> Result<()> {
        let board = board()?;
        board.begin(StepId::Start);
        board.end(StepId::Start, &Err(eyre!("no money")));
        let document = board.document();
        assert_eq!(
            (document.phase, document.message.as_str()),
            (Phase::Failed, "no money")
        );
        assert!(!board.try_reserve());
        Ok(())
    }

    #[test]
    fn a_dead_node_ends_the_step_that_runs() -> Result<()> {
        let board = board()?;
        board.begin(StepId::Start);
        board.end(StepId::Start, &Ok(()));
        board.begin(StepId::Payments);
        board.fail("Tempo ended");
        let document = board.document();
        assert_eq!(
            (document.phase, document.message.as_str()),
            (Phase::Failed, "Tempo ended")
        );
        let ended = |step: &Step| (step.status, step.error.clone());
        assert_eq!(
            document.steps[..3].iter().map(ended).collect::<Vec<_>>(),
            [
                (Status::Done, None),
                (Status::Failed, Some("Tempo ended".to_string())),
                (Status::Todo, None)
            ]
        );
        Ok(())
    }

    #[test]
    fn a_step_remembers_what_was_there_before_its_first_attempt() -> Result<()> {
        let board = board()?;
        let block = |number| board.publish(|view| view.chains.tempo.block = number);
        let before = || {
            let before = board.document().before;
            before.map(|view| view.chains.tempo.block)
        };
        assert_eq!(before(), None);
        block(1);
        board.begin(StepId::Start);
        block(2);
        board.end(StepId::Start, &Ok(()));
        assert_eq!(before(), Some(1));
        block(3);
        board.begin(StepId::Payments);
        block(4);
        board.end(StepId::Payments, &Err(eyre!("no answer")));
        board.begin(StepId::Payments);
        assert_eq!(before(), Some(3));
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_step_goes_on_with_the_part_that_failed() -> Result<()> {
        let board = board()?;
        board.begin(StepId::Start);
        board.end(StepId::Start, &Ok(()));

        let mut runs = [0; 3];
        let mut attempt = async |answer: &str| {
            let mut journal = board.begin(StepId::Payments);
            let mut outcome = Ok(());
            for (part, run) in runs.iter_mut().enumerate() {
                let work = async |journal: &mut Journal<'_>| {
                    *run += 1;
                    let answer = if part == 1 { answer } else { "1" };
                    journal.check(Place::Tempo, format!("part {part}"), "1", answer);
                    Ok(())
                };
                outcome = outcome.and(journal.part(work).await);
                if outcome.is_err() {
                    break;
                }
            }
            board.end(StepId::Payments, &outcome);
            (runs, board.document(), board.next_step())
        };

        let (runs, document, next) = attempt("2").await;
        let step = &document.steps[StepId::Payments as usize];
        assert_eq!(runs, [1, 1, 0]);
        assert_eq!(
            (document.phase, step.status),
            (Phase::Ready, Status::Failed)
        );
        assert_eq!(step.error.as_deref(), Some("part 1: expected 1, got 2"));
        assert_eq!(step.checks.len(), 2);
        assert_eq!(next, Some(StepId::Payments));

        let (runs, document, next) = attempt("1").await;
        let step = &document.steps[StepId::Payments as usize];
        assert_eq!(runs, [1, 2, 1]);
        assert_eq!((document.phase, step.status), (Phase::Ready, Status::Done));
        assert_eq!(step.error, None);
        assert_eq!(
            step.checks.iter().map(|check| check.ok).collect::<Vec<_>>(),
            [true; 3]
        );
        assert_eq!(next, Some(StepId::Rename));
        Ok(())
    }
}
