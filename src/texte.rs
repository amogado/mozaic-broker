//! Assainissement de tout texte d'origine externe avant affichage terminal
//! (sortie du helper broker, erreurs du vault) : caractères de contrôle
//! (C0/C1/DEL, dont ESC — injection OSC 52 presse-papiers / OSC 8 hyperlien)
//! → '?'. Plus masquage d'URL et nettoyage d'erreur, copiés de mozaic-auth.

/// Assainit un texte d'origine externe avant affichage terminal.
pub fn assainir_texte(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Retire le userinfo d'une URL (jamais de secret dans un message d'erreur).
pub fn masquer_url(url: &str) -> String {
    match url.find("://") {
        Some(i) => {
            let apres = &url[i + 3..];
            if let Some(at) = apres.find('@') {
                let suite = &apres[at + 1..];
                format!("{}://***@{}", &url[..i], suite)
            } else {
                url.to_string()
            }
        }
        None => {
            if let Some(at) = url.find('@') {
                format!("***@{}", &url[at + 1..])
            } else {
                url.to_string()
            }
        }
    }
}

/// Nettoie un message d'erreur : coupe avant tout bearer/cookie/token qui fuirait.
pub fn nettoyer_erreur(e: &str) -> String {
    let mut s = e.to_string();
    for mot in ["Bearer ", "authorization", "cookie", "token="] {
        if let Some(i) = s.to_lowercase().find(&mot.to_lowercase()) {
            s = format!("{}[masqué]", &s[..i]);
        }
    }
    s
}

/// Exige https (loopback accepté pour les tests) — fail-closed.
pub fn valider_url_https(url: &str, nom: &str) -> Result<(), String> {
    let u = url.to_ascii_lowercase();
    if u.starts_with("https://") {
        return Ok(());
    }
    let host = u
        .trim_start_matches("http://")
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("");
    if host == "127.0.0.1" || host == "localhost" || host == "[::1]" {
        return Ok(());
    }
    Err(format!(
        "{nom} doit être en https (http accepté seulement en loopback de test) : {}",
        masquer_url(url)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masquage_userinfo() {
        assert_eq!(
            masquer_url("https://user:secret@host:993/x"),
            "https://***@host:993/x"
        );
        assert_eq!(masquer_url("//u:s@h:9/x"), "***@h:9/x");
        assert_eq!(
            masquer_url("https://login.microsoftonline.com/common"),
            "https://login.microsoftonline.com/common"
        );
    }

    #[test]
    fn nettoyage_erreur_coupe_secret() {
        let e = nettoyer_erreur("POST https://x : bad uri Bearer abc.def token=zzz");
        assert!(!e.contains("abc.def"));
        assert!(!e.contains("zzz"));
        assert!(e.contains("[masqué]"));
    }

    #[test]
    fn https_ou_loopback() {
        assert!(valider_url_https("https://login.microsoftonline.com/common", "u").is_ok());
        assert!(valider_url_https("http://127.0.0.1:8899/token", "u").is_ok());
        assert!(valider_url_https("http://evil.example/token", "u").is_err());
    }

    #[test]
    fn assainir_texte_controle() {
        assert_eq!(assainir_texte("abc"), "abc");
        assert_eq!(assainir_texte("a\x1b]52;c;base64\x07b"), "a?]52;c;base64?b");
        assert_eq!(assainir_texte("a\r\nb"), "a??b");
        assert!(!assainir_texte("\u{1b}[31m").contains('\u{1b}'));
    }
}
