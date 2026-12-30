//! The people of the demo and their keys.

use alloy::{
    primitives::{Address, keccak256},
    signers::local::PrivateKeySigner,
};
use eyre::Result;
use serde::{Serialize, Serializer};

use crate::state::Place;

/// Somebody who acts in the demo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Person {
    /// Holds ACME directly on Tempo.
    Alice,
    /// Receives what a court order seizes.
    Court,
    /// Holds ACME in the private zone.
    Bob,
    /// Holds most of the private zone's ACME.
    Carol,
    /// May hold ACME until the issuer takes her off the list.
    Erin,
    /// Issues ACME.
    Acme,
    /// Issues dUSD.
    Bank,
    /// Is on no list of holders.
    Mallory,
    /// Runs the private zone and pays the fees of everybody on Tempo.
    Operator,
}

impl Person {
    /// Everybody, in the order of the variants.
    pub const ALL: [Self; 9] = [
        Self::Alice,
        Self::Court,
        Self::Bob,
        Self::Carol,
        Self::Erin,
        Self::Acme,
        Self::Bank,
        Self::Mallory,
        Self::Operator,
    ];

    /// The people the page shows, in its order.
    pub const SHOWN: [Self; 7] = [
        Self::Alice,
        Self::Court,
        Self::Bob,
        Self::Carol,
        Self::Erin,
        Self::Acme,
        Self::Bank,
    ];

    /// Short name in the state document.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Alice => "alice",
            Self::Court => "court",
            Self::Bob => "bob",
            Self::Carol => "carol",
            Self::Erin => "erin",
            Self::Acme => "acme",
            Self::Bank => "bank",
            Self::Mallory => "mallory",
            Self::Operator => "operator",
        }
    }

    /// Name on the page.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Alice => "Alice",
            Self::Court => "Court",
            Self::Bob => "Bob",
            Self::Carol => "Carol",
            Self::Erin => "Erin",
            Self::Acme => "Acme Corp",
            Self::Bank => "First Bank",
            Self::Mallory => "Mallory",
            Self::Operator => "Operator",
        }
    }

    /// What the person does, as the page says it.
    pub const fn role(self) -> &'static str {
        match self {
            Self::Alice => "Holds the stock directly on Tempo",
            Self::Court => "Receives what a court order seizes",
            Self::Bob | Self::Carol => "Holds in the private zone",
            Self::Erin => "Wants to hold the stock",
            Self::Acme => "Issues the stock",
            Self::Bank => "Issues the deposit",
            Self::Mallory => "Is on no list of holders",
            Self::Operator => "Runs the private zone",
        }
    }

    /// Where the person holds tokens.
    pub const fn place(self) -> Place {
        match self {
            Self::Bob | Self::Carol => Place::Zone,
            _ => Place::Tempo,
        }
    }
}

impl Serialize for Person {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.id())
    }
}

/// The key of everybody in the demo.
#[derive(Debug, Clone)]
pub struct Cast {
    keys: Vec<PrivateKeySigner>,
}

impl Cast {
    /// Derives a key for everybody from their name, so addresses are the same in every run. The
    /// operator uses the key that runs the private zone.
    pub fn new(operator: PrivateKeySigner) -> Result<Self> {
        let keys = Person::ALL
            .into_iter()
            .map(|person| match person {
                Person::Operator => Ok(operator.clone()),
                _ => PrivateKeySigner::from_bytes(&keccak256(format!("zone-demo/{}", person.id()))),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { keys })
    }

    /// The key of `person`.
    pub fn key(&self, person: Person) -> &PrivateKeySigner {
        &self.keys[person as usize]
    }

    /// The address of `person`, the same on every chain.
    pub fn address(&self, person: Person) -> Address {
        self.key(person).address()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everybody_has_the_key_of_their_own_name() -> Result<()> {
        let operator = PrivateKeySigner::random();
        let cast = Cast::new(operator.clone())?;
        assert_eq!(cast.address(Person::Operator), operator.address());
        for (index, person) in Person::ALL.into_iter().enumerate() {
            assert_eq!(person as usize, index);
        }
        assert_eq!(
            cast.address(Person::Erin),
            PrivateKeySigner::from_bytes(&keccak256("zone-demo/erin"))?.address()
        );
        Ok(())
    }
}
