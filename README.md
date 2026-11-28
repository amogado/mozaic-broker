# mozaic-broker

CLI qui obtient un token **Microsoft Graph via le broker SSO macOS**
(Company Portal / Platform SSO, PRT) — la seule voie « compliant device » sur
Mac, là où le device flow de `mozaic-auth` est refusé par Conditional Access
(`AADSTS50076/50079/50158`, testé contre le tenant bivwak.com, voir
`mozaic-auth/docs/specs/auth.md` §3).

Le token est stocké dans **mozaic-vault** sous la même clé que
mozaic-mailclient :

```
mailclient.<id>.oauth_token = {"access_token": …, "refresh_token": …, "expires_at": …}
```

→ `mozaic-mailclient` le consomme **sans aucun changement**.

## Architecture

```
mozaic-broker (Rust) ──spawn──> helper python3 + msal (enable_broker_on_mac=True)
      │                              │  acquire_token_* via Company Portal (PRT)
      │◄── token JSON sur stdout ────┘   (stderr MSAL assaini/tronçonné côté CLI)
      ▼
mozaic-vault (stdio)  +  comptes.json (~/.config/mozaic/mailclient)
```

Le Rust ne parle jamais directement à Microsoft : un helper Python embarqué
(`src/helper.py`, lancé via `python3 -`) fait le pont MSAL. Les secrets ne
vivent que dans le trousseau (mozaic-vault) — jamais dans stdout/stderr/logs.

## Prérequis macOS (vérifiés contre Microsoft Learn)

- **msal >= 1.31.0** avec l'extra broker : `pip install "msal[broker]>=1.31,<2"`
  (le broker macOS est introduit dans msal 1.31.0 — source :
  learn.microsoft.com/entra/msal/python/advanced/macos-broker).
- **Company Portal** installé (`/Applications/Company Portal.app`) — le Mac
  doit être enrôlé (Intune / Workplace Join Entra) pour que le PRT existe.
- Une **app publique** dans Entra (même APP_ID que mozaic-auth) avec les
  redirect URI `msal<APP_ID>://auth` et `http://localhost`, et les permissions
  Graph déléguées `Mail.ReadWrite`, `Mail.Send`, `User.Read`, `offline_access`.
- La CA du tenant doit accepter le broker (policy « compliant device » via
  Platform SSO).

`mozaic-broker doctor` vérifie tout ça (python3, msal + version + extra
broker, Company Portal, vault, comptes.json).

## Installation

```sh
cargo install --path .
pip install "msal[broker]>=1.31,<2"     # prérequis helper
mozaic-broker doctor
```

Build avec target dir partagé (disque limité) :

```sh
CARGO_TARGET_DIR=/Users/amogado/repos/mozaic-worktrees/target-partage cargo build
```

## Commandes

```
mozaic-broker login <id> [--account <email>] [--client-id <id>]
                                            # broker interactif (Company Portal), token au vault
mozaic-broker status [id]                   # validité du token (jamais sa valeur)
mozaic-broker list                          # comptes + état du token
mozaic-broker refresh <id> [--client-id]    # acquire_token_silent via le PRT
mozaic-broker logout <id>                   # supprime mailclient.<id>.oauth_token du vault
mozaic-broker doctor                        # python3, msal>=1.31+broker, Company Portal, vault, comptes.json
mozaic-broker help
```

Codes de sortie : `0` OK, `1` erreur nommée, `2` usage. Couleurs ANSI si TTY
(`NO_COLOR` pour couper). Aucun emoji. Le compte `<id>` doit exister dans
`~/.config/mozaic/mailclient/comptes.json` et être `office365` (créé via
`mozaic-mailclient` add_account / `mozaic-auth add`).

## Sécurité (fail-closed)

- Secrets uniquement via `mozaic-vault` spawné en stdio (timeout 30 s) —
  jamais en clair dans un fichier, un log ou la sortie du CLI (canary testée
  en e2e).
- Sorties du helper **assainies** : tout caractère de contrôle (C0/C1/ESC —
  injection OSC 52 presse-papiers / OSC 8) devient `?`, tronquées ; un helper
  compromis ne peut pas exfiltrer via ses messages.
- `expires_in` reçu clampé à 30 jours, calcul en `checked_add` — aucune panic
  sur une valeur énorme.
- `authority` construite depuis le tenant (charset validé) et exigée en
  **https** (loopback accepté en test) — refus avant tout spawn.
- stdout du helper plafonné à 1 Mo, timeout 300 s, helper tué au-delà.
- `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`,
  `gitleaks detect` clean.

## Env

| Variable | Rôle |
|---|---|
| `MAILCLIENT_ROOT` | racine des comptes (défaut `~/.config/mozaic/mailclient`) |
| `MOZAIC_VAULT_BIN` | binaire du vault (défaut `mozaic-vault`) |
| `MOZAIC_BROKER_PYTHON` | interpréteur python (défaut `python3`) |
| `MOZAIC_BROKER_HELPER` | remplace le helper embarqué (tests uniquement) |
| `MOZAIC_BROKER_SCOPE` | scopes Graph (défaut `Mail.ReadWrite Mail.Send User.Read offline_access`) |
| `NO_COLOR` | désactive les couleurs |

## Tests

```sh
cargo test    # unitaires + e2e (faux helper broker via MOZAIC_BROKER_HELPER + faux vault stdio)
```

## Limites honnêtes

Le broker macOS exige Company Portal + un Mac enrôlé. Sans ça, `doctor`
rapporte KO et le fallback reste `mozaic-auth` (device flow). Le test réel
contre un tenant protégé (bivwak.com) se fait à la main (`mozaic-broker login
pro`) — le résultat (succès ou code AADSTS exact) doit être rapporté tel quel,
aucun succès n'est prétendu sans avoir été constaté.

## Licence

PolyForm-Noncommercial-1.0.0
