//! The web server of the demo: one page, what it shows, and its three buttons.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header::ORIGIN},
    middleware::{Next, from_fn_with_state},
    response::{Html, IntoResponse as _, Response},
    routing::{get, post},
};
use eyre::Result;
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};

use crate::{
    board::Board,
    state::{Document, Event},
};

/// Which steps somebody asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    /// The next one.
    Next,
    /// All that are left.
    RunAll,
}

/// The server's side of the buttons.
#[derive(Debug, Clone)]
struct Page {
    board: Arc<Board>,
    pressed: mpsc::Sender<Button>,
    reset: Arc<Notify>,
}

/// The routes of the server that listens on `port`.
///
/// A button is sent to `pressed` after its step was reserved on `board`, so it is never asked for
/// twice. `reset` is notified when somebody wants to start from nothing.
pub fn router(
    board: Arc<Board>,
    pressed: mpsc::Sender<Button>,
    reset: Arc<Notify>,
    port: u16,
) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/api/state", get(state))
        .route("/api/events", get(events))
        .route("/api/next", post(next))
        .route("/api/run-all", post(run_all))
        .route("/api/reset", post(restart))
        .layer(from_fn_with_state(port, own_page_only))
        .with_state(Page {
            board,
            pressed,
            reset,
        })
}

/// Refuses requests with which another web page tries to press the buttons.
async fn own_page_only(State(port): State<u16>, request: Request, next: Next) -> Response {
    let own = |origin: &HeaderValue| {
        ["127.0.0.1", "localhost"]
            .iter()
            .any(|host| *origin == format!("http://{host}:{port}"))
    };
    let origin = request.headers().get(ORIGIN);
    if request.method() == Method::POST && !origin.is_none_or(own) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

/// The page itself. A debug build reads it from disk, so an edit needs no new build.
async fn page() -> Result<Html<String>, (StatusCode, String)> {
    #[cfg(debug_assertions)]
    let page = tokio::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/page/index.html"))
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("no page: {error}"),
            )
        })?;
    #[cfg(not(debug_assertions))]
    let page = include_str!("../page/index.html").to_string();
    Ok(Html(page))
}

async fn state(State(page): State<Page>) -> Json<Document> {
    Json(page.board.document())
}

async fn events(State(page): State<Page>) -> Json<Vec<Event>> {
    Json(page.board.events())
}

async fn next(State(page): State<Page>) -> (StatusCode, Json<Value>) {
    press(&page, Button::Next)
}

async fn run_all(State(page): State<Page>) -> (StatusCode, Json<Value>) {
    press(&page, Button::RunAll)
}

async fn restart(State(page): State<Page>) -> (StatusCode, Json<Value>) {
    page.reset.notify_one();
    (StatusCode::ACCEPTED, Json(json!({})))
}

fn press(page: &Page, button: Button) -> (StatusCode, Json<Value>) {
    let accepted = page.board.try_reserve() && page.pressed.try_send(button).is_ok();
    let status = if accepted {
        StatusCode::ACCEPTED
    } else {
        StatusCode::CONFLICT
    };
    (status, Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cast::Cast, collect::first_view, story::StepId};
    use alloy::signers::local::PrivateKeySigner;
    use reqwest::Client;
    use test_case::test_case;
    use tokio::net::TcpListener;

    /// Serves a new board. Returns it with the server's address and the other end of its buttons.
    async fn serve() -> Result<(Arc<Board>, String, mpsc::Receiver<Button>, Arc<Notify>)> {
        let cast = Cast::new(PrivateKeySigner::random())?;
        let board = Arc::new(Board::new(first_view(&cast)));
        let (pressed, buttons) = mpsc::channel(1);
        let reset = Arc::new(Notify::new());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let router = router(board.clone(), pressed, reset.clone(), port);
        tokio::spawn(async move { axum::serve(listener, router).await });
        Ok((board, format!("http://127.0.0.1:{port}"), buttons, reset))
    }

    #[test_case(None, StatusCode::CONFLICT; "a program without an origin")]
    #[test_case(Some("own"), StatusCode::CONFLICT; "the page itself")]
    #[test_case(Some("http://127.0.0.1:1"), StatusCode::FORBIDDEN; "another port")]
    #[test_case(Some("https://evil.example"), StatusCode::FORBIDDEN; "another host")]
    #[test_case(Some("null"), StatusCode::FORBIDDEN; "a sandboxed page")]
    #[tokio::test]
    async fn only_the_own_page_presses_buttons(
        origin: Option<&str>,
        expected: StatusCode,
    ) -> Result<()> {
        // The demo has not started yet, so an accepted request finds nothing to do.
        let (_board, url, _buttons, _reset) = serve().await?;
        let mut request = Client::new().post(format!("{url}/api/next"));
        if let Some(origin) = origin {
            request = request.header(ORIGIN, if origin == "own" { &url } else { origin });
        }
        assert_eq!(request.send().await?.status(), expected);
        Ok(())
    }

    #[tokio::test]
    async fn one_press_runs_one_step() -> Result<()> {
        let (board, url, mut buttons, reset) = serve().await?;
        board.begin(StepId::Start);
        board.end(StepId::Start, &Ok(()));

        let client = Client::new();
        let status = async |path: &str| {
            let answer = client.post(format!("{url}/api/{path}")).send().await?;
            Ok::<_, eyre::Report>(answer.status())
        };
        assert_eq!(status("next").await?, StatusCode::ACCEPTED);
        assert_eq!(buttons.try_recv()?, Button::Next);
        assert_eq!(status("next").await?, StatusCode::CONFLICT);
        assert_eq!(status("run-all").await?, StatusCode::CONFLICT);
        assert!(buttons.try_recv().is_err());

        board.end(StepId::Payments, &Ok(()));
        assert_eq!(status("run-all").await?, StatusCode::ACCEPTED);
        assert_eq!(buttons.try_recv()?, Button::RunAll);

        assert_eq!(status("reset").await?, StatusCode::ACCEPTED);
        reset.notified().await;
        Ok(())
    }
}
