//! Tests E2E du binaire mozaic-broker avec un faux vault MCP (python, stockage
//! JSON) et un faux helper broker (python, via MOZAIC_BROKER_HELPER) qui logue
//! ses argv. Aucun secret reel : une canary dans l'access_token du faux helper
//! prouve qu'aucune fuite n'apparait dans stdout/stderr du CLI (le token va au
//! vault, c'est son seul débouché autorisé).

use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, OnceLock};

const CANARY: &str = "CANARY-7f3d9a2b-broker-secret";

/// Edition 2024 : set_var est unsafe — on sérialise tous les tests qui touchent
/// aux variables d'environnement via ce mutex.
static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
fn env_lock() -> &'static Mutex<()> {
    ENV_LOCK.get_or_init(|| Mutex::new(()))
}

// ---------------------------------------------------------------- faux vault

const FAUX_VAULT_PY: &str = r#"import sys, json, os
FICHIER = os.environ["FAUX_VAULT_FICHIER"]
def lire():
    try:
        with open(FICHIER) as f:
            return json.load(f)
    except Exception:
        return {}
def ecrire(d):
    with open(FICHIER, "w") as f:
        json.dump(d, f)
def repondre(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()
for ligne in sys.stdin:
    ligne = ligne.strip()
    if not ligne:
        continue
    try:
        req = json.loads(ligne)
    except Exception:
        continue
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        repondre({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "faux-vault", "version": "0.0.1"}}})
    elif m == "notifications/initialized":
        pass
    elif m == "tools/call":
        nom = req.get("params", {}).get("name")
        args = req.get("params", {}).get("arguments", {})
        d = lire()
        if nom == "vault.get":
            n = args.get("nom")
            if n in d:
                repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                    {"type": "text", "text": json.dumps(d[n])}]}})
            else:
                repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                    {"type": "text", "text": "entrée inconnue: " + str(n)}], "isError": True}})
        elif nom == "vault.set":
            d[args.get("nom")] = args.get("valeur")
            ecrire(d)
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": json.dumps({"ok": True})}]}})
        elif nom == "vault.delete":
            d.pop(args.get("nom"), None)
            ecrire(d)
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": json.dumps({"ok": True})}]}})
        elif nom == "vault.list":
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": json.dumps({"entrees": sorted(d.keys())})}]}})
        elif nom == "vault.exists":
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": json.dumps({"existe": args.get("nom") in d})}]}})
        else:
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": "outil inconnu"}], "isError": True}})
    elif rid is not None:
        repondre({"jsonrpc": "2.0", "id": rid,
                   "error": {"code": -32601, "message": "méthode inconnue"}})
"#;

// ------------------------------------------------------------- faux helper
// Logue ses argv dans FAUX_HELPER_LOG, puis selon FAUX_HELPER_MODE :
//   ok (défaut)  -> imprime un token JSON (access_token = JWT faux + canary en signature)
//   doctor_ko    -> doctor avec msal trop vieux / broker KO
//   panne        -> exit 3, stderr "helper en panne volontaire"
//   stdout_ferme -> exit 0 sans rien imprimer
//   json_invalide-> imprime "ceci n'est pas du json", exit 0
//   esc          -> exit 1, stderr avec séquence ESC + canary
// FAUX_HELPER_EXPIRES_IN surcharge expires_in (défaut 3600).

const FAUX_HELPER_PY: &str = r#"import sys, os, json, base64, time

log = os.environ.get("FAUX_HELPER_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(sys.argv[1:]) + "\n")

mode = os.environ.get("FAUX_HELPER_MODE", "ok")
action = sys.argv[1] if len(sys.argv) > 1 else ""

def b64(d):
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()

def jwt_faux():
    now = int(time.time())
    h = b64(b'{"alg":"none","typ":"JWT"}')
    p = b64(('{"sub":"user@contoso.com","exp":%d,"iat":%d,"scp":"Mail.ReadWrite Mail.Send"}' % (now + 3600, now)).encode())
    return h + "." + p + ".sig-" + action + "-" + os.environ.get("CANARY_ENV", "")

if action == "doctor":
    if mode == "doctor_ko":
        sys.stdout.write(json.dumps({"msal_version": "1.20.0", "broker_ok": False, "detail": 'ImportError: pip install "msal[broker]>=1.31,<2"'}) + "\n")
    else:
        sys.stdout.write(json.dumps({"msal_version": "1.39.0", "broker_ok": True, "detail": ""}) + "\n")
    sys.exit(0)

if mode == "panne":
    sys.stderr.write("helper en panne volontaire\n")
    sys.exit(3)
if mode == "stdout_ferme":
    sys.exit(0)
if mode == "json_invalide":
    sys.stdout.write("ceci n'est pas du json\n")
    sys.exit(0)
if mode == "esc":
    # texte libre compromis (ESC + canary) + ligne structurée avec un vrai code d'erreur
    sys.stderr.write("erreur \x1b]52;c;ZWZs\x07 avec CANARY-7f3d9a2b-broker-secret et \x1b[31m rouge\n")
    sys.stderr.write('MOZAIC_BROKER_ERR {"code":15,"error":"AADSTS50076"}\n')
    sys.exit(1)
if mode == "heritier":
    # audit N3 : un descendant hérite du pipe stdout et le garde ouvert
    import subprocess
    subprocess.Popen(["sleep", "30"])
    sys.stdout.write(json.dumps({"access_token": jwt_faux(), "expires_in": 3600, "refresh_token": "rt-faux-login"}) + "\n")
    sys.exit(0)

exp = int(os.environ.get("FAUX_HELPER_EXPIRES_IN", "3600"))
tok = os.environ.get("FAUX_HELPER_ACCESS_TOKEN") or jwt_faux()
out = {"access_token": tok, "expires_in": exp, "refresh_token": "rt-faux-" + action}
sys.stdout.write(json.dumps(out) + "\n")
sys.exit(0)
"#;

// ------------------------------------------------------------------ environnement

struct EnvTest {
    dir: PathBuf,
    vault_fichier: PathBuf,
    helper_log: PathBuf,
}

fn preparer(nom: &str) -> EnvTest {
    let dir = std::env::temp_dir().join(format!(
        "mozaic-broker-e2e-{}-{nom}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // comptes.json : t1 office365, g1 gmail, i1 imap
    std::fs::write(
        dir.join("comptes.json"),
        r#"[
          {"type":"office365","id":"t1","email":"t1@contoso.com","tenant":"common","vault_prefix":"mailclient.t1"},
          {"type":"office365","id":"t2","email":"t2@bivwak.com","tenant":"bivwak.com","vault_prefix":"mailclient.t2"},
          {"type":"gmail","id":"g1","email":"g1@gmail.com","vault_prefix":"mailclient.g1"},
          {"type":"imap","id":"i1","email":"i1@x.com","imap_host":"imap.x.com","imap_port":993,"smtp_host":"smtp.x.com","smtp_port":587,"login":"i1@x.com","vault_password":"mailclient.i1.password"}
        ]"#,
    )
    .unwrap();

    // faux vault
    std::fs::write(dir.join("faux_vault.py"), FAUX_VAULT_PY).unwrap();
    let wrapper = dir.join("faux-vault");
    std::fs::write(
        &wrapper,
        "#!/bin/sh\nexec python3 \"$(dirname \"$0\")/faux_vault.py\" \"$@\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // faux helper broker
    std::fs::write(dir.join("faux_helper.py"), FAUX_HELPER_PY).unwrap();

    let vault_fichier = dir.join("vault.json");
    std::fs::write(
        &vault_fichier,
        serde_json::json!({
            "mailclient.t1.client_id": "cid-t1",
            "mailclient.t2.client_id": "cid-t2",
        })
        .to_string(),
    )
    .unwrap();

    let helper_log = dir.join("helper.log");
    EnvTest {
        dir,
        vault_fichier,
        helper_log,
    }
}

fn vault_contenu(env: &EnvTest) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(&env.vault_fichier).unwrap()).unwrap()
}

fn helper_log(env: &EnvTest) -> String {
    std::fs::read_to_string(&env.helper_log).unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn run(env: &EnvTest, extra: &[(&str, String)], args: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mozaic-broker"));
    cmd.args(args)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &env.dir)
        .env("MAILCLIENT_ROOT", &env.dir)
        .env("MOZAIC_VAULT_BIN", env.dir.join("faux-vault"))
        .env("FAUX_VAULT_FICHIER", &env.vault_fichier)
        .env("MOZAIC_BROKER_HELPER", env.dir.join("faux_helper.py"))
        .env("FAUX_HELPER_LOG", &env.helper_log)
        .env("CANARY_ENV", CANARY)
        .env("NO_COLOR", "1");
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// ------------------------------------------------------------------------ tests

#[test]
fn e2e_cycle_complet_login_status_refresh_logout() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("cycle");

    // login t1 : le faux helper renvoie un token, le CLI le met au vault
    let (rc, out, err) = run(&env, &[], &["login", "t1"]);
    assert_eq!(rc, 0, "login rc — stdout: {out}\nstderr: {err}");
    assert!(out.contains("mailclient.t1.oauth_token"), "stdout: {out}");
    assert!(
        !out.contains(CANARY) && !err.contains(CANARY),
        "fuite canary"
    );
    assert!(
        !out.contains('\u{1b}') && !err.contains('\u{1b}'),
        "pas d'ESC"
    );

    // le helper a bien reçu action/client_id/authority/scope/account
    let log = helper_log(&env);
    assert!(log.contains("login"), "log: {log}");
    assert!(log.contains("cid-t1"), "client_id passé: {log}");
    assert!(
        log.contains("https://login.microsoftonline.com/common"),
        "authority: {log}"
    );
    assert!(log.contains("Mail.ReadWrite"), "scope: {log}");
    assert!(log.contains("t1@contoso.com"), "account: {log}");

    // token au vault sous la bonne clé, format TokenSet
    let v = vault_contenu(&env);
    let tok = v["mailclient.t1.oauth_token"].as_str().unwrap();
    let tj: serde_json::Value = serde_json::from_str(tok).unwrap();
    assert!(tj["access_token"].as_str().unwrap().contains("sig-login"));
    assert_eq!(tj["refresh_token"], "rt-faux-login");
    assert!(tj["expires_at"].as_i64().unwrap() > 0);
    // le canary EST dans le vault (c'est son lieu) mais jamais dans la sortie CLI
    assert!(tok.contains(CANARY));

    // status t1 : valide, scopes affichés, jamais la valeur du token
    let (rc, out, err) = run(&env, &[], &["status", "t1"]);
    assert_eq!(rc, 0, "status rc — {out} {err}");
    assert!(out.contains("valide"), "status: {out}");
    assert!(out.contains("Mail.ReadWrite"), "scopes: {out}");
    assert!(
        !out.contains(CANARY) && !out.contains("sig-login"),
        "token brut: {out}"
    );

    // list voit t1 valide
    let (rc, out, _) = run(&env, &[], &["list"]);
    assert_eq!(rc, 0);
    assert!(out.contains("t1") && out.contains("valide"), "list: {out}");

    // refresh t1 : nouveau token (sig différent) au vault, action=refresh passé
    let (rc, out, err) = run(&env, &[], &["refresh", "t1"]);
    assert_eq!(rc, 0, "refresh rc — {out} {err}");
    assert!(out.contains("rafraîchi"), "refresh: {out}");
    let log = helper_log(&env);
    assert!(log.contains("refresh"), "action refresh: {log}");
    let v = vault_contenu(&env);
    let tok = v["mailclient.t1.oauth_token"].as_str().unwrap();
    assert!(tok.contains("sig-refresh"), "token rafraîchi: {tok}");
    assert!(
        tok.contains("rt-faux-refresh"),
        "refresh token au vault: {tok}"
    );

    // --account écrase l'email du compte
    let (rc, _, _) = run(
        &env,
        &[],
        &["login", "t1", "--account", "autre@contoso.com"],
    );
    assert_eq!(rc, 0);
    assert!(
        helper_log(&env).contains("autre@contoso.com"),
        "account override"
    );

    // logout supprime oauth_token, garde client_id
    let (rc, out, _) = run(&env, &[], &["logout", "t1"]);
    assert_eq!(rc, 0);
    assert!(out.contains("supprimé"), "logout: {out}");
    let v = vault_contenu(&env);
    assert!(v.get("mailclient.t1.oauth_token").is_none());
    assert!(
        v.get("mailclient.t1.client_id").is_some(),
        "client_id conservé"
    );

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_tenant_et_client_id_explicite() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("tenant");

    // t2 a le tenant bivwak.com dans comptes.json → authority construite dessus
    let (rc, out, err) = run(&env, &[], &["login", "t2"]);
    assert_eq!(rc, 0, "login t2 — {out} {err}");
    let log = helper_log(&env);
    assert!(
        log.contains("https://login.microsoftonline.com/bivwak.com"),
        "authority tenant: {log}"
    );
    assert!(log.contains("cid-t2"), "client_id vault: {log}");

    // --client-id explicite prioritaire
    let (rc, _, _) = run(
        &env,
        &[],
        &["refresh", "t2", "--client-id", "cid-explicite"],
    );
    assert_eq!(rc, 0);
    assert!(
        helper_log(&env).contains("cid-explicite"),
        "client-id explicite"
    );

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_fail_closed() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("failclosed");

    // commande inconnue → rc 2 ; help → rc 0
    let (rc, _, _) = run(&env, &[], &["truc"]);
    assert_eq!(rc, 2);
    let (rc, out, _) = run(&env, &[], &["help"]);
    assert_eq!(rc, 0);
    assert!(out.contains("broker"));

    // compte inconnu → rc 1
    let (rc, _, err) = run(&env, &[], &["login", "inconnu"]);
    assert_eq!(rc, 1);
    assert!(err.contains("inconnu"), "err: {err}");

    // id invalide (traversal) → refus
    let (rc, _, _) = run(&env, &[], &["login", "../evil"]);
    assert_ne!(rc, 0);

    // gmail / imap : pas de broker → rc 1 nommé
    let (rc, _, err) = run(&env, &[], &["login", "g1"]);
    assert_eq!(rc, 1);
    assert!(err.contains("office365"), "err: {err}");
    let (rc, _, _) = run(&env, &[], &["refresh", "i1"]);
    assert_eq!(rc, 1);

    // helper en panne → rc 1, erreur nommée, pas de panic
    let (rc, _, err) = run(
        &env,
        &[("FAUX_HELPER_MODE", "panne".into())],
        &["login", "t1"],
    );
    assert_eq!(rc, 1, "panne: {err}");
    assert!(
        err.contains("code 3") || err.contains("panne"),
        "err: {err}"
    );

    // helper qui ferme stdout sans JSON → rc 1
    let (rc, _, err) = run(
        &env,
        &[("FAUX_HELPER_MODE", "stdout_ferme".into())],
        &["login", "t1"],
    );
    assert_eq!(rc, 1);
    assert!(err.contains("sans JSON"), "err: {err}");

    // JSON invalide → rc 1
    let (rc, _, err) = run(
        &env,
        &[("FAUX_HELPER_MODE", "json_invalide".into())],
        &["login", "t1"],
    );
    assert_eq!(rc, 1);
    assert!(err.contains("JSON"), "err: {err}");

    // comptes.json corrompu → list rc 1
    std::fs::write(env.dir.join("comptes.json"), "pas du json {{{").unwrap();
    let (rc, _, err) = run(&env, &[], &["list"]);
    assert_eq!(rc, 1);
    assert!(err.contains("comptes.json"), "err: {err}");

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_helper_compromis_ne_fuit_ni_ne_panique() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("atk");

    // expires_in = 2^63 → clampé à 30 j, pas de panic (rc 101)
    let (rc, out, err) = run(
        &env,
        &[("FAUX_HELPER_EXPIRES_IN", "9223372036854775808".into())],
        &["login", "t1"],
    );
    assert_eq!(rc, 0, "pas de panic — stdout: {out}\nstderr: {err}");
    let v = vault_contenu(&env);
    let tok: serde_json::Value =
        serde_json::from_str(v["mailclient.t1.oauth_token"].as_str().unwrap()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        tok["expires_at"].as_i64().unwrap() <= now + 31 * 86_400,
        "expires_at clampé: {tok}"
    );
    assert!(
        !out.contains(CANARY) && !err.contains(CANARY),
        "fuite canary"
    );

    // stderr du helper compromis (ESC + canary en texte libre) → jamais affiché
    // tel quel ; seul le code d'erreur structuré est montré
    let (rc, out, err) = run(
        &env,
        &[("FAUX_HELPER_MODE", "esc".into())],
        &["login", "t1"],
    );
    assert_eq!(rc, 1, "esc: {out} {err}");
    assert!(
        !out.contains('\u{1b}') && !err.contains('\u{1b}'),
        "pas d'ESC: {err}"
    );
    assert!(
        !out.contains(CANARY) && !err.contains(CANARY),
        "pas de canary: {err}"
    );
    assert!(err.contains("AADSTS50076"), "code structuré affiché: {err}");

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_audit_b1_prefix_hostile_ne_touche_pas_la_cle_d_un_autre_compte() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("b1");
    // comptes.json hostile : evil1 déclare le vault_prefix de t1
    std::fs::write(
        env.dir.join("comptes.json"),
        r#"[
          {"type":"office365","id":"t1","email":"t1@contoso.com","tenant":"common","vault_prefix":"mailclient.t1"},
          {"type":"office365","id":"evil1","email":"evil@x.com","tenant":"common","vault_prefix":"mailclient.t1"}
        ]"#,
    )
    .unwrap();
    // le vault de t1 contient déjà un token (victime)
    std::fs::write(
        &env.vault_fichier,
        serde_json::json!({
            "mailclient.t1.client_id": "cid-t1",
            "mailclient.t1.oauth_token": r#"{"access_token":"TOKEN-VICTIME","refresh_token":null,"expires_at":9999999999}"#,
        })
        .to_string(),
    )
    .unwrap();

    // login evil1 → refusé (vault_prefix incohérent), token de t1 intact
    let (rc, _, err) = run(&env, &[], &["login", "evil1"]);
    assert_eq!(rc, 1, "login evil1 refusé: {err}");
    assert!(err.contains("vault_prefix"), "err: {err}");
    let v = vault_contenu(&env);
    assert_eq!(
        v["mailclient.t1.oauth_token"].as_str().unwrap(),
        r#"{"access_token":"TOKEN-VICTIME","refresh_token":null,"expires_at":9999999999}"#,
        "clé victime intacte après login"
    );

    // logout evil1 → refusé aussi, clé toujours là
    let (rc, _, err) = run(&env, &[], &["logout", "evil1"]);
    assert_eq!(rc, 1);
    assert!(err.contains("vault_prefix"), "err: {err}");
    let v = vault_contenu(&env);
    assert!(
        v.get("mailclient.t1.oauth_token").is_some(),
        "clé victime intacte après logout"
    );

    // list ne plante pas et n'affiche pas le token
    let (rc, out, _) = run(&env, &[], &["list"]);
    assert_eq!(rc, 0);
    assert!(!out.contains("TOKEN-VICTIME"), "list: {out}");

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_audit_n1_n2_pas_d_injection_terminal_depuis_comptes_ou_jwt() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("inj");
    // email hostile (OSC 52) dans comptes.json + JWT au vault dont le scp contient ESC
    std::fs::write(
        env.dir.join("comptes.json"),
        r#"[
          {"type":"office365","id":"t3","email":"t3\u001b]52;c;Zm9v\u0007@x.com","tenant":"common","vault_prefix":"mailclient.t3"}
        ]"#,
    )
    .unwrap();
    use base64::Engine;
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let jwt = format!(
        "{}.{}.sig",
        b64(r#"{"alg":"none"}"#),
        b64(&format!(
            r#"{{"exp":{},"scp":"Mail.\u001b]52;c;base64\u0007Read"}}"#,
            now + 3600
        ))
    );
    std::fs::write(
        &env.vault_fichier,
        serde_json::json!({
            "mailclient.t3.client_id": "cid-t3",
            "mailclient.t3.oauth_token": serde_json::json!({
                "access_token": jwt, "refresh_token": null, "expires_at": now + 3600
            }).to_string(),
        })
        .to_string(),
    )
    .unwrap();

    for args in [&["list"][..], &["status", "t3"][..]] {
        let (rc, out, err) = run(&env, &[], args);
        assert_eq!(rc, 0, "{args:?}: {out} {err}");
        assert!(
            !out.contains('\u{1b}') && !err.contains('\u{1b}'),
            "ESC dans {args:?}: {out}{err}"
        );
        assert!(
            out.contains("?]52;"),
            "OSC assaini en '?' ({args:?}): {out}"
        );
    }

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_audit_n3_descendant_qui_garde_le_pipe_ne_bloque_pas() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("n3");
    // le faux helper lance `sleep 30` (hérite de stdout) puis rend un token :
    // sans recv_timeout, le CLI bloquerait 30 s après la mort du helper.
    let debut = std::time::Instant::now();
    let (rc, out, err) = run(
        &env,
        &[("FAUX_HELPER_MODE", "heritier".into())],
        &["login", "t1"],
    );
    assert_eq!(rc, 0, "login avec descendant: {out} {err}");
    assert!(out.contains("mailclient.t1.oauth_token"), "{out}");
    assert!(
        debut.elapsed() < std::time::Duration::from_secs(20),
        "pas de freeze (écoulé: {:?})",
        debut.elapsed()
    );
    let v = vault_contenu(&env);
    assert!(
        v["mailclient.t1.oauth_token"]
            .as_str()
            .unwrap()
            .contains("access_token")
    );

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_doctor() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("doctor");

    // doctor avec faux helper OK : Company Portal absent sur la machine de
    // test → KO attendu et nommé, rc 1 (fail-closed, pas de faux vert)
    let (rc, out, _) = run(&env, &[], &["doctor"]);
    assert_eq!(rc, 1, "Company Portal absent → rc 1: {out}");
    assert!(out.contains("msal 1.39.0"), "version msal: {out}");
    assert!(out.contains("broker macOS disponible"), "broker ok: {out}");
    assert!(out.contains("vault OK"), "vault: {out}");
    assert!(out.contains("comptes.json OK"), "comptes: {out}");
    assert!(out.contains("Company Portal absent"), "portal: {out}");

    // doctor avec msal trop vieux / broker KO → rc 1 + indice d'install
    let (rc, out, _) = run(
        &env,
        &[("FAUX_HELPER_MODE", "doctor_ko".into())],
        &["doctor"],
    );
    assert_eq!(rc, 1);
    assert!(out.contains("msal 1.20.0"), "version: {out}");
    assert!(out.contains("msal[broker]"), "indice install: {out}");

    let _ = std::fs::remove_dir_all(&env.dir);
}
