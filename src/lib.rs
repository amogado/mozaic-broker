//! mozaic-broker : obtient un token Microsoft Graph via le broker SSO macOS
//! (Company Portal / PRT, helper python3 + msal) et le stocke dans
//! mozaic-vault sous `mailclient.<id>.oauth_token` — même clé que
//! mozaic-mailclient, consommable tel quel.
//!
//! - le Rust ne parle jamais directement à Microsoft : tout passe par le
//!   helper broker spawné (script python embarqué, `src/helper.py`)
//! - secrets uniquement via `mozaic-vault mcp` en stdio — jamais en clair
//! - contrat dans docs/specs/broker.md

pub mod broker;
pub mod cli;
pub mod comptes;
pub mod texte;
pub mod token;
pub mod vault;

#[derive(Debug)]
pub struct Erreur(pub String);

pub type Res<T> = Result<T, Erreur>;

impl From<String> for Erreur {
    fn from(s: String) -> Self {
        Erreur(s)
    }
}

impl std::fmt::Display for Erreur {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
