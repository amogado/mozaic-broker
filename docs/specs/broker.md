# Spécification mozaic-broker — token Microsoft Graph via le broker SSO macOS

## 1. Objectif et contexte prouvé

`mozaic-auth` (device flow) a été testé en réel contre le tenant bivwak.com :
les clients publics first-party sont refusés (`AADSTS70003`) et une policy CA
« compliant device » renvoie `AADSTS50076/50079/50158` — **structurel** : un
device flow headless ne peut pas prouver l'état du device (voir
`mozaic-auth/docs/specs/auth.md` §3). La seule voie « compliant device » sur
Mac passe par le **broker SSO Microsoft** (Company Portal / Platform SSO) qui
émet un PRT et des tokens avec claims device.

`mozaic-broker` est un CLI Rust qui obtient un token Microsoft Graph **via le
broker** et le stocke dans `mozaic-vault` sous la même clé que
mozaic-mailclient/mozaic-auth :

```
mailclient.<id>.oauth_token = {"access_token": …, "refresh_token": …, "expires_at": …}
```

→ `mozaic-mailclient` consomme le token **sans aucun changement**.

## 2. Architecture

```
mozaic-broker (Rust) ──spawn──> helper broker (python3 + msal, broker macOS)
      │                              │  acquire_token_*_with_broker via Company Portal (PRT)
      │◄── token JSON sur stdout ────┘   (stderr MSAL jeté/tronçonné)
      ▼
mozaic-vault (stdio, clés mailclient.<id>.*)  +  comptes.json (~/.config/mozaic/mailclient)
```

- Le Rust ne parle **jamais** directement à Microsoft : tout passe par le
  helper, un script Python embarqué (`src/helper.py`, chargé via
  `include_str!`, lancé avec `python3 -`). En test, `MOZAIC_BROKER_HELPER`
  remplace le helper par un faux.
- Le helper fait
  `msal.PublicClientApplication(client_id, authority=…, enable_broker_on_mac=True)`
  puis `acquire_token_silent` (refresh) ou `acquire_token_interactive` (login),
  et imprime **uniquement** le JSON du token sur stdout.
- **Vérifié contre Microsoft Learn** (learn.microsoft.com/entra/msal/python/advanced/macos-broker,
  consulté à la rédaction de cette spec) : le broker macOS existe depuis
  **msal 1.31.0**, s'installe via `pip install "msal[broker]>=1.31,<2"`, et le
  kwarg macOS est **`enable_broker_on_mac=True`** (le `enable_broker=True` du
  brief désigne le broker Windows/WAM ; sur macOS c'est `enable_broker_on_mac`).
  Le broker exige **Company Portal** installé (Mac enrôlé Intune/Entra) et le
  Enterprise SSO plug-in. Redirect URI de l'app publique :
  `msal<APP_ID>://auth` + `http://localhost`.

## 3. Contrat CLI (miroir de mozaic-auth)

```
mozaic-broker login <id> [--account <email>] [--client-id <id>]
mozaic-broker status [id]
mozaic-broker list
mozaic-broker refresh <id> [--client-id <id>]
mozaic-broker logout <id>
mozaic-broker doctor
mozaic-broker help
```

- `login` : broker interactif (ouvre Company Portal si besoin), puis écrit
  `mailclient.<id>.oauth_token` au vault.
- `refresh` : `acquire_token_silent` via le PRT (broker) — ne lit pas
  l'ancien token.
- `logout` : supprime `mailclient.<id>.oauth_token` du vault (client_id
  conservé, id public non secret).
- `status [id]` : lit le vault, affiche validité / exp JWT / scopes — **jamais
  la valeur du token**.
- `doctor` : python3, msal installé + version >= 1.31 + extra broker,
  Company Portal présent, vault OK, comptes.json lisible.

Codes de sortie : 0 OK, 1 erreur nommée, 2 usage. Couleurs ANSI si TTY
(`NO_COLOR` pour couper), aucun emoji, messages en français.

Comptes lus depuis `~/.config/mozaic/mailclient/comptes.json`
(`MAILCLIENT_ROOT` pour les tests) — même format que mozaic-auth
(`src/comptes.rs` copiable tel quel). Seuls les comptes `office365` passent
par le broker (gmail/imap → erreur nommée).

- `client_id` : `--client-id` > `mailclient.<id>.client_id` au vault.
- `authority` : `https://login.microsoftonline.com/<tenant>` (tenant du compte,
  charset validé, URL https validée fail-closed).
- `scope` : défaut Graph `Mail.ReadWrite Mail.Send User.Read offline_access`,
  surcharge `MOZAIC_BROKER_SCOPE`.
- `account` : `--account <email>` sinon l'email du compte.

## 4. Contrat du helper (spawn)

```
python3 - <action> <client_id> <authority> <scope> [account]     # helper embarqué via stdin
python3 <MOZAIC_BROKER_HELPER> <action> …                        # tests
```

- `action` = `login` | `refresh` | `doctor`.
- **stdout** : une seule ligne JSON. `login`/`refresh` :
  `{"access_token": "…", "refresh_token": "…"?, "expires_in": <sec>}` ;
  `doctor` : `{"msal_version": "…", "broker_ok": bool, "detail": "…"}`.
- **stderr** : logs MSAL / erreurs — le CLI les assainit (caractères de contrôle
  → `?`) et tronque ; un helper compromis ne doit pas pouvoir exfiltrer via ses
  messages.
- exit : 0 OK ; 2 usage ; 10 msal absent ; 11 init broker KO ; 12 aucun
  compte broker ; 13 silent KO ; 14 pas de résultat ; 15 broker a refusé
  (error/error_description, assainis côté CLI).
- Le CLI plafonne stdout à 1 Mo, stderr à 8 Ko, timeout 300 s (login
  interactif), puis tue le helper.

## 5. Sécurité (fail-closed)

- Secrets **uniquement** via `mozaic-vault` spawné en stdio (contrat
  `vault.list`/`vault.get`/`vault.set`/`vault.delete`, client stdio + timeout
  30 s copié de `mozaic-auth/src/vault.rs`).
- Jamais de secret dans stdout/stderr/logs du CLI : canary dans les tests e2e
  (dans le `access_token` du faux helper) ; sorties du helper assainies
  (C0/C1/ESC → `?`, tronquées) — leçon des audits mozaic-auth F1/F5.
- `expires_in` reçu clampé à 30 jours, `expires_at = now + min(expires_in,
  30 j) − 60` avec `checked_add` — `expires_in = 2^63` ne panique pas, la
  réponse est clampée (pas d'overflow i64).
- Le token reçu n'est jamais affiché, seulement écrit au vault.
- `authority` construite depuis le tenant validé + `valider_url_https`
  (https exigé, loopback accepté en test).
- `cargo clippy --all-targets -- -D warnings` clean, `cargo fmt --check`
  clean, `gitleaks detect` clean (avant le premier push).

## 6. Tests

- Unitaires : parsing args, contrat TokenSet, statut, `date_lisible`,
  assainissement, parsing de la réponse du helper (JSON invalide, objet non
  conforme, `expires_in` énorme → clamp), validation client_id/tenant/scope,
  comparaison de version msal.
- E2E (`tests/e2e.rs`, binaire via `env!("CARGO_BIN_EXE_mozaic-broker")`) avec
  **faux helper** (`MOZAIC_BROKER_HELPER` → script python de test qui logue
  ses argv dans `FAUX_HELPER_LOG`) et **faux vault** (wrapper shell + python,
  état dans un JSON — même pattern que `mozaic-auth/tests/e2e.rs`). Scénarios :
  login OK → token au vault sous `mailclient.<id>.oauth_token` + argv du helper
  contiennent bien client_id/authority/scope/account ; status/list ; refresh ;
  logout ; canary jamais dans stdout/stderr ; helper en panne → rc 1 nommé ;
  helper qui ferme stdout sans JSON → rc 1 ; JSON invalide → rc 1 ;
  `expires_in = 2^63` → clampé, pas de panic ; ESC + canary dans stderr du
  helper → assainis ; gmail/imap → rc 1 nommé ; comptes.json corrompu → rc 1 ;
  doctor (faux helper doctor OK/KO + Company Portal absent sur la machine de
  test → KO attendu et affiché).

## 7. Limites honnêtes (fail-closed)

- Le **test réel contre bivwak.com n'est pas fait par l'agent** : il demande
  Company Portal + un Mac enrôlé + un humain devant l'écran. Sur le poste de
  développement de cette spec, Company Portal est absent et `msal` n'est pas
  installé → `doctor` rapporte KO, et aucun claim de succès n'est fait. Le
  test réel est à faire par Vincent (`mozaic-broker login pro`) et son résultat
  (succès ou code AADSTS exact) sera rapporté tel quel.
- Si le broker macOS n'est pas dispo (msal < 1.31, pas d'extra `broker`, pas
  de Company Portal), le fallback documenté est `mozaic-auth` (device flow).

## 8. Definition of done (commandes)

1. Repo `amogado/mozaic-broker` public, `main` pushé, README +
   `docs/specs/broker.md`.
2. `cargo test` 100 % vert ; `cargo clippy --all-targets -- -D warnings` ;
   `cargo fmt --check` ; `gitleaks detect` clean.
3. Audit adverse mené par un regard indépendant (sous-agent), failles prouvées
   corrigées et re-testées, audit publié dans `docs/audits/`.
4. `cargo install --path .` → `mozaic-broker doctor` et `help` fonctionnent.
5. Test réel broker tenté par Vincent, résultat rapporté tel quel.
6. Le token au vault est consommable par mozaic-mailclient sans modification
   (vérifié en lisant la clé, jamais en l'affichant).
