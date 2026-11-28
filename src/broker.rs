//! Spawn du helper broker (python3 + msal, broker macOS) et parsing de sa
//! réponse. Le Rust ne parle jamais directement à Microsoft.
//!
//! Fail-closed :
//! - entrées validées avant spawn (client_id, authority https, scope sans
//!   caractères de contrôle, tenant à charset restreint)
//! - stdout plafonné à 1 Mo, stderr à 8 Ko (threads de lecture bornés),
//!   timeout 300 s puis kill du helper
//! - stderr du helper assaini (caractères de contrôle → '?') et tronqué :
//!   un helper compromis ne doit pas pouvoir exfiltrer via ses messages
//! - expires_in clampé (30 j max), expires_at en checked_add : aucune panic
//! - le token reçu n'est jamais affiché, seulement renvoyé pour le vault

use serde_json::Value;
use std::io::Read;
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use crate::texte::{assainir_texte, valider_url_https};
use crate::token::TokenSet;

/// Script python embarqué (helper MSAL broker).
pub const HELPER_SOURCE: &str = include_str!("helper.py");

/// Timeout global du helper (login interactif peut ouvrir Company Portal).
pub const TIMEOUT_BROKER_SECS: u64 = 300;
/// Plafond de lecture de stdout du helper (1 Mo).
pub const TAILLE_STDOUT_MAX: usize = 1_048_576;
/// Plafond de lecture de stderr du helper.
pub const TAILLE_STDERR_MAX: usize = 8_192;
/// expires_in reçu du helper : clamp à 30 jours (comme mozaic-auth).
pub const EXPIRES_IN_MAX_TOKEN: u64 = 30 * 86_400;
/// msal minimum pour le broker macOS (vérifié : learn.microsoft.com — le
/// broker macOS est introduit dans msal 1.31.0, extra `msal[broker]>=1.31,<2`).
pub const MSAL_MIN: (u32, u32) = (1, 31);
/// Chemin attendu de Company Portal sur macOS.
pub const COMPANY_PORTAL_APP: &str = "/Applications/Company Portal.app";

/// Scope Graph par défaut (identique à mozaic-auth / mozaic-mailclient).
pub const SCOPES_DEFAUT: &str = "https://graph.microsoft.com/Mail.ReadWrite https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/User.Read offline_access";

/// Lit un flux par chunks (émis un par un sur le channel) jusqu'à EOF ou
/// erreur. Le lecteur bloque si un descendant du helper garde le pipe ouvert.
fn lire_borne<R: Read + Send + 'static>(mut r: R) -> Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut tmp = [0u8; 8192];
        loop {
            match r.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(tmp[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    rx
}

/// Collecte les chunks reçus, plafonné à `cap`. Termine à EOF (channel fermé)
/// ou après 2 s sans nouveau chunk — un descendant du helper qui hérite du
/// pipe ne doit pas bloquer le CLI indéfiniment (audit N3).
fn vider_borne(rx: Receiver<Vec<u8>>, cap: usize) -> String {
    let mut buf: Vec<u8> = Vec::new();
    // Termine à EOF (channel fermé) ou après 2 s sans chunk (pipe tenu ouvert
    // par un descendant du helper).
    while let Ok(chunk) = rx.recv_timeout(Duration::from_secs(2)) {
        if buf.len() <= cap {
            let take = (cap + 1 - buf.len()).min(chunk.len());
            buf.extend_from_slice(&chunk[..take]);
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Appel du helper broker. `action` = login | refresh | doctor.
/// Renvoie (code de sortie, stdout, stderr) — bruts, plafonnés.
pub fn spawn_helper(
    action: &str,
    client_id: &str,
    authority: &str,
    scope: &str,
    compte: Option<&str>,
) -> Result<(i32, String, String), String> {
    valider_client_id(client_id)?;
    valider_url_https(authority, "authority").map_err(|e| format!("refus avant spawn: {e}"))?;
    if scope.is_empty() || scope.chars().any(|c| c.is_control()) {
        return Err("scope invalide (vide ou caractères de contrôle)".into());
    }
    let python = std::env::var("MOZAIC_BROKER_PYTHON").unwrap_or_else(|_| "python3".to_string());
    let helper_externe = std::env::var("MOZAIC_BROKER_HELPER").ok();
    let mut cmd = Command::new(&python);
    match &helper_externe {
        Some(h) => {
            cmd.arg(h);
            cmd.stdin(Stdio::null());
        }
        None => {
            // Helper embarqué : le script passe par stdin (`python3 -`).
            cmd.arg("-");
            cmd.stdin(Stdio::piped());
        }
    }
    cmd.arg(action).arg(client_id).arg(authority).arg(scope);
    if let Some(c) = compte {
        cmd.arg(c);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child: Child = cmd
        .spawn()
        .map_err(|e| format!("lancement de {python} impossible: {e}"))?;
    if helper_externe.is_none() {
        let mut stdin = child.stdin.take().ok_or("stdin helper indisponible")?;
        let src = HELPER_SOURCE.to_string();
        std::thread::spawn(move || {
            let _ = stdin.write_all(src.as_bytes());
            let _ = stdin.flush();
            // stdin drop ici : EOF pour `python3 -`
        });
    }
    let stdout = child.stdout.take().ok_or("stdout helper indisponible")?;
    let stderr = child.stderr.take().ok_or("stderr helper indisponible")?;
    let rx_out = lire_borne(stdout);
    let rx_err = lire_borne(stderr);
    let deadline = Instant::now() + Duration::from_secs(TIMEOUT_BROKER_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "helper broker bloqué (timeout {TIMEOUT_BROKER_SECS}s), tué"
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("attente du helper: {e}")),
        }
    };
    // Le process est mort, mais un descendant peut hériter des pipes et les
    // garder ouverts (audit N3) : collecte avec timeout, jamais de blocage
    // indéfini.
    let out = vider_borne(rx_out, TAILLE_STDOUT_MAX);
    let err = vider_borne(rx_err, TAILLE_STDERR_MAX);
    Ok((status.code().unwrap_or(-1), out, err))
}

/// Exécute le helper (login / refresh) et parse sa réponse en TokenSet.
pub fn executer_helper(
    action: &str,
    client_id: &str,
    authority: &str,
    scope: &str,
    compte: Option<&str>,
    maintenant: i64,
) -> Result<TokenSet, String> {
    let (rc, stdout, stderr) = spawn_helper(action, client_id, authority, scope, compte)?;
    match parser_reponse_token(&stdout, maintenant) {
        Ok(t) if rc == 0 => Ok(t),
        Ok(_) => Err(format!(
            "helper {action} a renvoyé un token mais a quitté avec le code {rc} — refusé"
        )),
        Err(e) => {
            if rc == 0 {
                Err(e)
            } else {
                // Jamais de texte libre du helper à l'écran : seul le champ
                // "error" de sa ligne structurée, assaini et plafonné.
                let detail = extraire_erreur_structuree(&stderr)
                    .map(|c| format!(": {c}"))
                    .unwrap_or_default();
                Err(format!(
                    "helper {action} a échoué (code {rc}){}{}",
                    detail,
                    indice_pour_code(rc)
                ))
            }
        }
    }
}

/// Indice fixe (texte du CLI, pas du helper) pour les codes de sortie connus.
pub fn indice_pour_code(rc: i32) -> &'static str {
    match rc {
        10 => " — msal absent : pip install \"msal[broker]>=1.31,<2\"",
        12 => " — aucun compte broker : fais login d'abord",
        13 => " — acquire_token_silent via PRT a échoué : relance login",
        _ => "",
    }
}

/// Résultat du `doctor` du helper.
pub struct DoctorHelper {
    pub msal_version: String,
    pub broker_ok: bool,
    pub detail: String,
}

/// Lance le helper avec action=doctor et parse sa réponse JSON.
pub fn doctor_helper() -> Result<DoctorHelper, String> {
    let (rc, stdout, stderr) = spawn_helper(
        "doctor",
        "00000000-0000-0000-0000-000000000000",
        "https://login.microsoftonline.com/common",
        SCOPES_DEFAUT,
        None,
    )?;
    let v: Value = serde_json::from_str(stdout.trim()).map_err(|e| {
        let detail = extraire_erreur_structuree(&stderr)
            .map(|c| format!(": {c}"))
            .unwrap_or_default();
        format!("doctor helper: stdout illisible (code {rc}, {e}){detail}")
    })?;
    Ok(DoctorHelper {
        msal_version: v
            .get("msal_version")
            .and_then(Value::as_str)
            .unwrap_or("inconnu")
            .to_string(),
        broker_ok: v.get("broker_ok").and_then(Value::as_bool).unwrap_or(false),
        detail: v
            .get("detail")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

/// Parse la ligne JSON du helper en TokenSet. `expires_in` clampé, aucun
/// overflow possible. Le token n'est jamais logué ici.
pub fn parser_reponse_token(stdout: &str, maintenant: i64) -> Result<TokenSet, String> {
    let t = stdout.trim();
    if t.is_empty() {
        return Err("helper a fermé stdout sans JSON".into());
    }
    let v: Value =
        serde_json::from_str(t).map_err(|e| format!("helper: stdout n'est pas un JSON ({e})"))?;
    let obj = v
        .as_object()
        .ok_or("helper: stdout n'est pas un objet JSON")?;
    let access = obj
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("helper: réponse sans access_token")?;
    let refresh = obj
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::to_string);
    let brut = obj
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(3600);
    let exp = brut.min(EXPIRES_IN_MAX_TOKEN) as i64;
    let expires_at = maintenant
        .checked_add(exp)
        .and_then(|x| x.checked_sub(60))
        .ok_or_else(|| "expires_in hors limites, réponse refusée".to_string())?;
    Ok(TokenSet {
        access_token: access.to_string(),
        refresh_token: refresh,
        expires_at,
    })
}

/// Extrait le champ "error" de la dernière ligne structurée
/// `MOZAIC_BROKER_ERR {"code":…,"error":"…"}` du stderr du helper. C'est le
/// SEUL texte du helper autorisé à l'affichage : assaini (caractères de
/// contrôle → '?') et plafonné. Le texte libre du helper n'est jamais affiché
/// (un helper compromis ne doit pas pouvoir exfiltrer via ses messages).
pub fn extraire_erreur_structuree(stderr: &str) -> Option<String> {
    let ligne = stderr
        .lines()
        .rev()
        .find(|l| l.starts_with("MOZAIC_BROKER_ERR "))?;
    let v: Value = serde_json::from_str(ligne.trim_start_matches("MOZAIC_BROKER_ERR ")).ok()?;
    let err = v.get("error").and_then(Value::as_str)?;
    if err.is_empty() {
        return None;
    }
    let s: String = assainir_texte(err).chars().take(64).collect();
    if s.is_empty() { None } else { Some(s) }
}

/// client_id : GUID ou id d'app, charset restreint (spawn en argv sans shell,
/// mais on refuse toute entrée exotique avant même de lancer le helper).
pub fn valider_client_id(client_id: &str) -> Result<(), String> {
    if client_id.is_empty() || client_id.len() > 128 {
        return Err("client_id vide ou trop long".into());
    }
    if !client_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
    {
        return Err("client_id invalide (a-z 0-9 - . _ uniquement)".into());
    }
    Ok(())
}

/// tenant : charset restreint pour construire une authority sûre.
pub fn valider_tenant(tenant: &str) -> Result<(), String> {
    if tenant.is_empty() || tenant.len() > 128 {
        return Err("tenant vide ou trop long".into());
    }
    if tenant.starts_with('.') || tenant.starts_with('-') {
        return Err("tenant invalide".into());
    }
    if !tenant
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
    {
        return Err("tenant invalide (a-z 0-9 - . uniquement)".into());
    }
    Ok(())
}

/// Construit l'authority https depuis le tenant (jamais depuis une URL libre).
pub fn authority_depuis_tenant(tenant: &str) -> Result<String, String> {
    valider_tenant(tenant)?;
    let a = format!("https://login.microsoftonline.com/{tenant}");
    valider_url_https(&a, "authority")?;
    Ok(a)
}

/// Compare une version msal "x.y.z…" à MSAL_MIN. true si >= 1.31.
pub fn version_msal_ok(v: &str) -> bool {
    let nums: Vec<u32> = v
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().unwrap_or(0))
        .collect();
    let maj = nums.first().copied().unwrap_or(0);
    let min = nums.get(1).copied().unwrap_or(0);
    (maj, min) >= MSAL_MIN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reponse_ok() {
        let now = 1_000_000;
        let t = parser_reponse_token(
            r#"{"access_token":"at","refresh_token":"rt","expires_in":3600}"#,
            now,
        )
        .unwrap();
        assert_eq!(t.access_token, "at");
        assert_eq!(t.refresh_token.as_deref(), Some("rt"));
        assert_eq!(t.expires_at, now + 3600 - 60);
    }

    #[test]
    fn parse_reponse_refus() {
        assert!(parser_reponse_token("", 0).is_err());
        assert!(parser_reponse_token("pas du json", 0).is_err());
        assert!(parser_reponse_token("[1,2]", 0).is_err());
        assert!(parser_reponse_token(r#"{"expires_in":3600}"#, 0).is_err());
        assert!(parser_reponse_token(r#"{"access_token":""}"#, 0).is_err());
    }

    #[test]
    fn expires_in_énorme_clampé_sans_panic() {
        let now = 1_000_000i64;
        // 2^63 : clampé à 30 jours, pas d'overflow.
        let t = parser_reponse_token(
            r#"{"access_token":"at","expires_in":9223372036854775808}"#,
            now,
        )
        .unwrap();
        assert_eq!(t.expires_at, now + (EXPIRES_IN_MAX_TOKEN as i64) - 60);
        // u64::MAX aussi
        let t = parser_reponse_token(
            r#"{"access_token":"at","expires_in":18446744073709551615}"#,
            now,
        )
        .unwrap();
        assert!(t.expires_at <= now + (EXPIRES_IN_MAX_TOKEN as i64));
    }

    #[test]
    fn validations() {
        assert!(valider_client_id("04b07795-8ddb-461a-bbee-02f9e1bf7b46").is_ok());
        assert!(valider_client_id("").is_err());
        assert!(valider_client_id("a b").is_err());
        assert!(valider_client_id("a;rm").is_err());
        assert!(valider_tenant("common").is_ok());
        assert!(valider_tenant("bivwak.com").is_ok());
        assert!(valider_tenant("../evil").is_err());
        assert!(valider_tenant("a b").is_err());
        assert_eq!(
            authority_depuis_tenant("bivwak.com").unwrap(),
            "https://login.microsoftonline.com/bivwak.com"
        );
        assert!(authority_depuis_tenant("evil\n.com").is_err());
    }

    #[test]
    fn version_msal() {
        assert!(version_msal_ok("1.31.0"));
        assert!(version_msal_ok("1.39.0"));
        assert!(version_msal_ok("2.0.0"));
        assert!(!version_msal_ok("1.30.2"));
        assert!(!version_msal_ok("0.9"));
        assert!(!version_msal_ok("inconnu"));
    }

    #[test]
    fn erreur_structuree_seul_champ_error_assaini() {
        // ligne structurée présente → seul le champ error, assaini + plafonné
        let e = extraire_erreur_structuree(
            "texte libre avec CANARY-xxx et \x1b]52;c;base64\x07\nMOZAIC_BROKER_ERR {\"code\":15,\"error\":\"AADSTS50076\"}\n",
        );
        assert_eq!(e.as_deref(), Some("AADSTS50076"));
        // pas de ligne structurée → rien (le texte libre n'est jamais affiché)
        assert!(extraire_erreur_structuree("libre CANARY-xxx \x1b[31m").is_none());
        // champ error avec caractères de contrôle (échappés JSON) → assaini
        let e = extraire_erreur_structuree(
            "MOZAIC_BROKER_ERR {\"code\":15,\"error\":\"bad\\u001b]52;c;x\\u0007\"}",
        );
        let e = e.unwrap();
        assert!(!e.contains('\u{1b}'));
        assert!(e.starts_with("bad?]52;"));
        // champ error trop long → plafonné
        let long = "E".repeat(500);
        let e = extraire_erreur_structuree(&format!(
            "MOZAIC_BROKER_ERR {{\"code\":15,\"error\":\"{long}\"}}"
        ))
        .unwrap();
        assert!(e.chars().count() <= 64);
        // JSON cassé → rien
        assert!(extraire_erreur_structuree("MOZAIC_BROKER_ERR pas-json").is_none());
    }

    #[test]
    fn helper_embarque_non_vide() {
        assert!(HELPER_SOURCE.contains("enable_broker_on_mac=True"));
        assert!(HELPER_SOURCE.contains("msal[broker]"));
    }
}
