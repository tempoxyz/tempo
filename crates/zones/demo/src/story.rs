//! The ten steps, in order, and what the page says about them.

use serde::Serialize;

/// A step of the story.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StepId {
    /// Issue both tokens and bring them into the zone.
    Start,
    /// Pay in private.
    Payments,
    /// Give the stock a new name.
    Rename,
    /// Split the stock 4 for 1.
    Split,
    /// Pay a cash dividend.
    Dividend,
    /// Pay interest on the deposit.
    Interest,
    /// Freeze and seize shares.
    Seize,
    /// Take a holder off the list.
    Block,
    /// Buy all shares for cash and cancel them.
    Merger,
    /// Compare what the zone owes with what backs it.
    Reconcile,
}

impl StepId {
    /// All steps in the order they run.
    pub const ALL: [Self; 10] = [
        Self::Start,
        Self::Payments,
        Self::Rename,
        Self::Split,
        Self::Dividend,
        Self::Interest,
        Self::Seize,
        Self::Block,
        Self::Merger,
        Self::Reconcile,
    ];

    /// Title on the page.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::Payments => "Private payments",
            Self::Rename => "New name",
            Self::Split => "Stock split, 4 for 1",
            Self::Dividend => "Cash dividend",
            Self::Interest => "Interest on the deposit, 1%",
            Self::Seize => "Freeze and seizure",
            Self::Block => "Block a holder",
            Self::Merger => "Cash merger, 1,700 for each token",
            Self::Reconcile => "Everything adds up",
        }
    }

    /// What happens in the step and why it matters.
    pub const fn text(self) -> &'static str {
        match self {
            Self::Start => {
                "Acme Corp issues a stock with 18 decimals and First Bank a deposit token. Holders \
                 keep them in two places: directly on Tempo and in a private zone."
            }
            Self::Payments => {
                "Bob pays Carol in private, and only a total is visible on Tempo. Mallory is on no \
                 list and is refused."
            }
            Self::Rename => {
                "The issuer renames the token. Both chains show the new name, and nobody has to \
                 swap tokens."
            }
            Self::Split => {
                "The issuer changes one number, the multiplier. Every wallet shows four times as \
                 many shares, and no balance moves."
            }
            Self::Dividend => {
                "Acme pays 1.00 dUSD for each token, 0.25 for each share shown. The portal pulls \
                 the money for its holders, and each of them claims in the private zone."
            }
            Self::Interest => {
                "First Bank pays interest in the deposit token itself, with the same call the \
                 stock used."
            }
            Self::Seize => {
                "A court order: part of Alice's shares are frozen, then moved. The same order \
                 reaches Carol in the private zone."
            }
            Self::Block => {
                "Erin loses the right to hold ACMG. From then on nobody can send her any."
            }
            Self::Merger => {
                "Acme is bought for cash. The stock is cancelled everywhere, and every holder is \
                 paid in dUSD."
            }
            Self::Reconcile => "No ACMG is left, and the zone is backed by exactly what it owes.",
        }
    }
}
