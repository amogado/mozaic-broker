//! UX du CLI mozaic-broker : couleurs ANSI (désactivées si non-TTY ou
//! NO_COLOR), tables alignées, aucun emoji. Codes sortie 0/1/2, messages FR.

use std::io::IsTerminal;
use std::path::Path;

use crate::Erreur;
use crate::broker::{self, COMPANY_PORTAL_APP, SCOPES_DEFAUT};
use crate::comptes::{self, Compte};
use crate::texte::assainir_texte;
use crate::token::{self, Statut, TokenSet};
use crate::vault::Vault;

pub struct Ui {
    couleur: bool,
}

impl Ui {
    pub fn nouveau() -> Self {
        let couleur = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Ui { couleur }
    }

    fn c(&self, code: &str, s: &str) -> String {
        if self.couleur {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn ok(&self, s: &str) -> String {
        self.c("32", s)
    }
    pub fn err(&self, s: &str) -> String {
        self.c("31", s)
    }
    pub fn info(&self, s: &str) -> String {
        self.c("36", s)
    }
    pub fn fort(&self, s: &str) -> String {
        self.c("1;33", s)
    }
}

/// Affiche une erreur en stderr, assainie (jamais de caractères de contrôle
/// venus de l'extérieur — helper broker, vault) et tronquée.
fn afficher_erreur(ui: &Ui, e: &str) {
    let t: String = assainir_texte(e).chars().take(400).collect();
    eprintln!("{} {t}", ui.err("erreur:"));
}

pub fn usage() -> String {
    "mozaic-broker — token Microsoft Graph via le broker SSO macOS (Company Portal / PRT)

USAGE:
  mozaic-broker login <id> [--account <email>] [--client-id <id>]
                                              broker interactif (Company Portal si besoin),
                                              ecrit mailclient.<id>.oauth_token au vault
  mozaic-broker status [id]                   validite du token (jamais sa valeur)
  mozaic-broker list                          comptes + etat du token
  mozaic-broker refresh <id> [--client-id <id>]
                                              acquire_token_silent via le PRT (broker)
  mozaic-broker logout <id>                   supprime mailclient.<id>.oauth_token du vault
  mozaic-broker doctor                        python3, msal>=1.31+broker, Company Portal,
                                              vault, comptes.json
  mozaic-broker help

Le compte <id> doit exister dans ~/.config/mozaic/mailclient/comptes.json et
etre office365 (broker = Microsoft uniquement). client_id : --client-id sinon
mailclient.<id>.client_id au vault. Le token est stocke au vault sous
mailclient.<id>.oauth_token — mozaic-mailclient le consomme tel quel.

Env: MAILCLIENT_ROOT, MOZAIC_VAULT_BIN, MOZAIC_BROKER_PYTHON,
     MOZAIC_BROKER_HELPER (tests), MOZAIC_BROKER_SCOPE, NO_COLOR"
        .to_string()
}

pub struct Args {
    pub commande: String,
    pub id: Option<String>,
    /// Options --clef valeur génériques (account, client-id, ...).
    pub opts: Vec<(String, String)>,
}

impl Args {
    pub fn opt(&self, nom: &str) -> Option<&str> {
        self.opts
            .iter()
            .find(|(k, _)| k == nom)
            .map(|(_, v)| v.as_str())
    }
}

pub fn parser(args: &[String]) -> Result<Args, String> {
    let mut commande = String::new();
    let mut id = None;
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Err("help".into()),
            autre if autre.starts_with("--") => {
                let nom = autre.trim_start_matches("--").to_string();
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| format!("--{nom} attend une valeur"))?
                    .clone();
                opts.push((nom, val));
            }
            autre if commande.is_empty() => commande = autre.to_string(),
            autre if id.is_none() && !autre.starts_with('-') => id = Some(autre.to_string()),
            autre => return Err(format!("argument inattendu: {autre}")),
        }
        i += 1;
    }
    if commande.is_empty() {
        return Err("help".into());
    }
    Ok(Args { commande, id, opts })
}

pub fn executer(args: &[String], ui: &Ui) -> i32 {
    match parser(args) {
        Err(e) if e == "help" => {
            println!("{}", usage());
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e);
            eprintln!("\n{}", usage());
            2
        }
        Ok(a) => match a.commande.as_str() {
            "help" | "--help" => {
                println!("{}", usage());
                0
            }
            "login" => cmd_login(&a, ui),
            "status" => cmd_status(&a, ui),
            "list" => cmd_list(ui),
            "refresh" => cmd_refresh(&a, ui),
            "logout" => cmd_logout(&a, ui),
            "doctor" => cmd_doctor(ui),
            autre => {
                eprintln!(
                    "{} commande inconnue: {autre}\n\n{}",
                    ui.err("erreur:"),
                    usage()
                );
                2
            }
        },
    }
}

fn maintenant() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Charge comptes + vault ; renvoie l'erreur formatée en code 1.
fn ouvrir() -> Result<(Vec<Compte>, Vault), Erreur> {
    let comptes = comptes::charger(&comptes::racine()).map_err(Erreur)?;
    let vault = Vault::lancer().map_err(Erreur)?;
    Ok((comptes, vault))
}

fn trouver_compte<'a>(comptes: &'a [Compte], a: &Args) -> Result<&'a Compte, Erreur> {
    let id =
        a.id.clone()
            .ok_or_else(|| Erreur("il manque <id> du compte".into()))?;
    if !comptes::id_valide(&id) {
        return Err(Erreur(format!("id '{id}' invalide")));
    }
    comptes::trouver(comptes, &id)
        .ok_or_else(|| Erreur(format!("compte '{id}' inconnu (voir mozaic-broker list)")))
}

/// Préfixe vault d'un compte, sous réserve de la convention stricte
/// `mailclient.<id>` (audit B1 : un comptes.json hostile ou mal édité ne doit
/// jamais pouvoir cibler la clé vault d'un AUTRE compte).
fn prefix_de(c: &Compte) -> Result<String, Erreur> {
    let id = c.id();
    if !comptes::id_valide(id) {
        return Err(Erreur(format!(
            "id de compte invalide dans comptes.json : '{}'",
            assainir_texte(id)
        )));
    }
    let attendu = format!("mailclient.{id}");
    match c.vault_prefix() {
        Some(p) if p == attendu => Ok(p.to_string()),
        Some(p) => Err(Erreur(format!(
            "vault_prefix '{p}' incohérent pour le compte '{id}' (attendu '{attendu}') — comptes.json à corriger"
        ))),
        None => Err(Erreur("compte sans vault_prefix".into())),
    }
}

/// Compte office365 avec préfixe vault, sinon erreur nommée (broker = MS only).
fn trouver_compte_o365<'a>(
    comptes: &'a [Compte],
    a: &Args,
) -> Result<(&'a Compte, String), Erreur> {
    let c = trouver_compte(comptes, a)?;
    match c.provider() {
        "office365" => {}
        autre => {
            return Err(Erreur(format!(
                "le compte '{}' est {autre} — le broker SSO ne vaut que pour office365 (voir mozaic-auth)",
                c.id()
            )));
        }
    }
    let prefix = prefix_de(c)?;
    Ok((c, prefix))
}

/// client_id : --client-id > vault <prefix>.client_id.
fn client_id_pour(a: &Args, vault: &mut Vault, prefix: &str) -> Result<String, Erreur> {
    if let Some(c) = a.opt("client-id") {
        return Ok(c.to_string());
    }
    match vault.get(&format!("{prefix}.client_id")) {
        Ok(c) if !c.is_empty() => Ok(c),
        _ => Err(Erreur(format!(
            "pas de client_id pour '{prefix}' (vault {prefix}.client_id) — cree le compte via mailclient add_account ou mozaic-auth add"
        ))),
    }
}

fn scope() -> String {
    std::env::var("MOZAIC_BROKER_SCOPE").unwrap_or_else(|_| SCOPES_DEFAUT.to_string())
}

/// login / refresh commun : appelle le helper broker et écrit le token au vault.
fn broker_et_vault(
    action: &str,
    a: &Args,
    comptes: &[Compte],
    vault: &mut Vault,
) -> Result<TokenSet, Erreur> {
    let (c, prefix) = trouver_compte_o365(comptes, a)?;
    let client_id = client_id_pour(a, vault, &prefix)?;
    let authority = broker::authority_depuis_tenant(c.tenant()).map_err(Erreur)?;
    let account = a
        .opt("account")
        .map(str::to_string)
        .unwrap_or_else(|| c.email().to_string());
    let jeton = broker::executer_helper(
        action,
        &client_id,
        &authority,
        &scope(),
        Some(&account),
        maintenant(),
    )
    .map_err(Erreur)?;
    let cle = format!("{prefix}.oauth_token");
    vault
        .set(
            &cle,
            &jeton.to_json(),
            "token OAuth mailclient (broker SSO macOS)",
        )
        .map_err(|e| Erreur(format!("écriture vault impossible: {e}")))?;
    Ok(jeton)
}

fn cmd_login(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            let (c, prefix) = match trouver_compte_o365(&comptes, a) {
                Ok(x) => x,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            println!(
                "{} broker SSO macOS pour {} — Company Portal peut s'ouvrir…",
                ui.info("[1/1]"),
                assainir_texte(c.email())
            );
            match broker_et_vault("login", a, &comptes, &mut vault) {
                Ok(t) => {
                    println!(
                        "  {} token stocké au vault ({prefix}.oauth_token) — valide {} min, refresh {}",
                        ui.ok("OK"),
                        ((t.expires_at - maintenant()).max(0)) / 60,
                        if t.refresh_token.is_some() {
                            "présent"
                        } else {
                            "absent"
                        }
                    );
                    0
                }
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    1
                }
            }
        }
        Err(e) => {
            afficher_erreur(ui, &e.0);
            1
        }
    }
}

fn cmd_refresh(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            if let Err(e) = trouver_compte_o365(&comptes, a) {
                afficher_erreur(ui, &e.to_string());
                return 1;
            }
            match broker_et_vault("refresh", a, &comptes, &mut vault) {
                Ok(t) => {
                    println!(
                        "{} token rafraîchi via le PRT (broker) pour '{}' — valide {} min",
                        ui.ok("OK"),
                        a.id.as_deref()
                            .map(assainir_texte)
                            .unwrap_or_else(|| "?".into()),
                        ((t.expires_at - maintenant()).max(0)) / 60
                    );
                    0
                }
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    1
                }
            }
        }
        Err(e) => {
            afficher_erreur(ui, &e.0);
            1
        }
    }
}

fn etat_token(vault: &mut Vault, prefix: &str) -> String {
    let cle = format!("{prefix}.oauth_token");
    match vault.get(&cle) {
        Ok(j) => match TokenSet::from_json(&j) {
            Some(t) => token::statut_texte(&t.statut(maintenant()), maintenant()),
            None => "token illisible".to_string(),
        },
        Err(_) => "pas de token".to_string(),
    }
}

fn cmd_list(ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            if comptes.is_empty() {
                println!(
                    "{} aucun compte. Cree-en un via mozaic-mailclient add_account ou mozaic-auth add.",
                    ui.info("info:")
                );
                return 0;
            }
            println!(
                "{:<16} {:<10} {:<34} {}",
                ui.fort("COMPTE"),
                ui.fort("PROVIDER"),
                ui.fort("EMAIL"),
                ui.fort("TOKEN")
            );
            for c in &comptes {
                let etat = match c.vault_prefix() {
                    None => "mdp au vault".to_string(),
                    Some(_) => match prefix_de(c) {
                        Ok(prefix) => etat_token(&mut vault, &prefix),
                        Err(_) => "vault_prefix invalide".to_string(),
                    },
                };
                println!(
                    "{:<16} {:<10} {:<34} {}",
                    assainir_texte(c.id()),
                    c.provider(),
                    assainir_texte(c.email()),
                    etat
                );
            }
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e.to_string());
            1
        }
    }
}

fn cmd_status(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            let liste: Vec<&Compte> = match &a.id {
                Some(id) => {
                    if !comptes::id_valide(id) {
                        afficher_erreur(ui, &format!("id '{id}' invalide"));
                        return 2;
                    }
                    match comptes::trouver(&comptes, id) {
                        Some(c) => vec![c],
                        None => {
                            eprintln!(
                                "{} compte '{}' inconnu",
                                ui.err("erreur:"),
                                assainir_texte(id)
                            );
                            return 1;
                        }
                    }
                }
                None => comptes.iter().collect(),
            };
            for c in liste {
                println!("{} {}", ui.fort("compte"), assainir_texte(c.id()));
                println!("  provider : {}", c.provider());
                println!("  email    : {}", assainir_texte(c.email()));
                if c.vault_prefix().is_none() {
                    println!("  vault    : mailclient.<id>.password (mot de passe IMAP)");
                    continue;
                }
                let prefix = match prefix_de(c) {
                    Ok(p) => p,
                    Err(_) => {
                        println!("  vault    : vault_prefix invalide dans comptes.json");
                        continue;
                    }
                };
                for suffixe in ["client_id", "oauth_token"] {
                    let cle = format!("{prefix}.{suffixe}");
                    let present = vault.existe(&cle);
                    println!(
                        "  vault {:<12}: {}",
                        suffixe,
                        if present { "présent" } else { "absent" }
                    );
                }
                let cle = format!("{prefix}.oauth_token");
                if let Ok(j) = vault.get(&cle)
                    && let Some(t) = TokenSet::from_json(&j)
                {
                    let now = maintenant();
                    match t.statut(now) {
                        Statut::Valide { expires_at } => println!(
                            "  token    : {} expire dans {} min (le {})",
                            ui.ok("valide"),
                            (expires_at - now) / 60,
                            date_lisible(expires_at)
                        ),
                        Statut::Expire { expires_at } => println!(
                            "  token    : {} depuis le {} (refresh {})",
                            ui.err("expiré"),
                            date_lisible(expires_at),
                            if t.refresh_token.is_some() {
                                "disponible"
                            } else {
                                "absent"
                            }
                        ),
                        Statut::Absent => {}
                    }
                    let (exp, scp) = token::infos_affichage(&t.access_token);
                    if let Some(exp) = exp {
                        println!("  jwt exp  : {} ({})", exp, date_lisible(exp));
                    }
                    if let Some(scp) = scp {
                        // scp vient du payload JWT lu au vault : assaini (audit N2)
                        println!("  scopes   : {}", assainir_texte(&scp));
                    }
                    // jamais la valeur du token
                }
            }
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e.to_string());
            1
        }
    }
}

fn cmd_logout(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            let c = match trouver_compte(&comptes, a) {
                Ok(c) => c,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            if c.vault_prefix().is_none() {
                eprintln!(
                    "{} le compte '{}' est IMAP, pas de token broker à supprimer.",
                    ui.err("erreur:"),
                    assainir_texte(c.id())
                );
                return 1;
            }
            let prefix = match prefix_de(c) {
                Ok(p) => p,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            // client_id conservé (id public, non secret, utile à mailclient)
            let cle = format!("{prefix}.oauth_token");
            let mut supprimes = 0;
            if vault.existe(&cle) {
                if let Err(e) = vault.delete(&cle) {
                    afficher_erreur(ui, &format!("suppression {cle}: {e}"));
                    return 1;
                }
                supprimes += 1;
            }
            println!(
                "{} {} secret(s) supprimé(s) du vault pour '{}'",
                ui.ok("OK"),
                supprimes,
                assainir_texte(c.id())
            );
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e.0);
            1
        }
    }
}

fn cmd_doctor(ui: &Ui) -> i32 {
    let mut rc = 0;
    // python3
    let python = std::env::var("MOZAIC_BROKER_PYTHON").unwrap_or_else(|_| "python3".to_string());
    match std::process::Command::new(&python)
        .arg("--version")
        .output()
    {
        Ok(o) if o.status.success() => println!(
            "{} {python} OK ({})",
            ui.ok("OK"),
            String::from_utf8_lossy(&o.stdout).trim()
        ),
        _ => {
            println!(
                "{} {python} introuvable — requis pour le helper broker",
                ui.err("KO")
            );
            rc = 1;
        }
    }
    // msal + broker via le helper (action doctor)
    match broker::doctor_helper() {
        Ok(d) => {
            let version_ok = broker::version_msal_ok(&d.msal_version);
            if version_ok && d.broker_ok {
                println!(
                    "{} msal {} OK, broker macOS disponible",
                    ui.ok("OK"),
                    d.msal_version
                );
            } else if !version_ok {
                println!(
                    "{} msal {} < 1.31 — installe: pip install \"msal[broker]>=1.31,<2\"",
                    ui.err("KO"),
                    d.msal_version
                );
                rc = 1;
            } else {
                println!(
                    "{} broker macOS indisponible (msal {}) : {}",
                    ui.err("KO"),
                    d.msal_version,
                    assainir_texte(&d.detail)
                        .chars()
                        .take(200)
                        .collect::<String>()
                );
                rc = 1;
            }
        }
        Err(e) => {
            // code 10 = msal absent : on ajoute l'indice d'install (texte du CLI)
            let indice = if e.contains("code 10") {
                broker::indice_pour_code(10)
            } else {
                ""
            };
            println!("{} helper broker: {e}{indice}", ui.err("KO"));
            rc = 1;
        }
    }
    // Company Portal
    if Path::new(COMPANY_PORTAL_APP).exists() {
        println!(
            "{} Company Portal présent ({COMPANY_PORTAL_APP})",
            ui.ok("OK")
        );
    } else {
        println!(
            "{} Company Portal absent ({COMPANY_PORTAL_APP}) — requis pour le broker SSO (Mac enrôlé Intune/Entra)",
            ui.err("KO")
        );
        rc = 1;
    }
    // vault
    match Vault::lancer() {
        Ok(mut v) => match v.list() {
            Ok(liste) => println!("{} mozaic-vault OK ({} entrées)", ui.ok("OK"), liste.len()),
            Err(e) => {
                println!("{} vault.list: {e}", ui.err("KO"));
                rc = 1;
            }
        },
        Err(e) => {
            println!("{} mozaic-vault: {e}", ui.err("KO"));
            rc = 1;
        }
    }
    // comptes.json
    let root = comptes::racine();
    match comptes::charger(&root) {
        Ok(liste) => println!(
            "{} comptes.json OK ({} compte(s)) dans {}",
            ui.ok("OK"),
            liste.len(),
            root.display()
        ),
        Err(e) => {
            println!("{} {e}", ui.err("KO"));
            rc = 1;
        }
    }
    if rc == 0 {
        println!("{}", ui.ok("installation saine"));
    }
    rc
}

/// "2026-01-05 10:00 UTC" depuis un timestamp Unix (sans dep chrono).
pub fn date_lisible(ts: i64) -> String {
    let jours = ts.div_euclid(86_400);
    let reste = ts.rem_euclid(86_400);
    let (h, m, s) = (reste / 3600, (reste % 3600) / 60, reste % 60);
    let z = jours + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args() {
        let a = parser(&[
            "login".into(),
            "pro".into(),
            "--account".into(),
            "a@b.com".into(),
        ])
        .unwrap();
        assert_eq!(a.commande, "login");
        assert_eq!(a.id.as_deref(), Some("pro"));
        assert_eq!(a.opt("account"), Some("a@b.com"));
        let a = parser(&["list".into()]).unwrap();
        assert_eq!(a.commande, "list");
        assert!(a.id.is_none());
        assert!(parser(&["login".into(), "--account".into()]).is_err());
        assert!(parser(&["--help".into()]).is_err());
        assert!(parser(&["login".into(), "a".into(), "b".into()]).is_err());
    }

    #[test]
    fn date_lisible_epoch() {
        assert_eq!(date_lisible(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(date_lisible(1_767_268_800), "2026-01-01 12:00:00 UTC");
    }
}
