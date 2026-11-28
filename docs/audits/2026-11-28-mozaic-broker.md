## Audit adverse — SHA 6273c7715a8c5120da754bb3a7823a4b83cf015b

Périmètre : origin/main@6273c7715a8c5120da754bb3a7823a4b83cf015b (dépôt entier)

Audit mené le 2026-11-28 par un auditeur adverse indépendant (modus-operandi étape 4), en lecture seule sur le dépôt au SHA audité (HEAD = 6273c77) et avec des bancs exécutés dans /tmp uniquement (faux vault MCP python, faux helper python via MOZAIC_BROKER_HELPER, comptes.json de test sous MAILCLIENT_ROOT=/tmp/audit-broker/root, CARGO_TARGET_DIR=/tmp/audit-target). Aucun test contre Microsoft, aucun login réel, aucune modification du code du dépôt. 10 essais consommés.

## Bancs de re-vérification (auteur) — constatés conformes

1. `cargo test` → 20 unitaires + 5 e2e, 25/25 ok :
   `running 20 tests / test result: ok. 20 passed` puis `running 5 tests / test result: ok. 5 passed` (e2e_cycle_complet_login_status_refresh_logout, e2e_doctor, e2e_fail_closed, e2e_helper_compromis_ne_fuit_ni_ne_panique, e2e_tenant_et_client_id_explicite).
2. `cargo clippy --all-targets -- -D warnings` → `Finished` sans aucun warning ; `cargo fmt --check` → clean ; `gitleaks detect --source .` → `no leaks found`.

## Tentatives d'attaque et constats (commande + sortie)

### Essai 3 — Injection terminal via comptes.json (`list`) — PROUVÉ
comptes.json de test avec `email` contenant OSC 8 et `id` contenant OSC 52 :
```
$ mozaic-broker list | cat -v
COMPTE           PROVIDER   EMAIL                              TOKEN
t1               office365  user@x.com                         pas de token
evil1            office365  a^[]8;;http://evil.example^GCLICK^[]8;;^G@b.com pas de token
esc^[]52;c;Zm9vYmFy^Gid office365  b@x.com                            pas de token
$ grep -c $'\x1b' out_list.txt → 2   (INJECTION ESC CONFIRMÉE dans list)
```
`src/cli.rs` `cmd_list` imprime `c.id()` / `c.email()` bruts (lignes ~360-368) ; `cmd_status` imprime `c.id()` et `c.email()` bruts ; `cmd_login` imprime `c.email()` brut dans `[1/1] broker SSO macOS pour …` (constaté aussi dans la sortie de l'essai 5 : `a^[]8;;http://evil.example^G…`). Seuls les messages d'erreur passent par `afficher_erreur` (assaini) — pas les affichages normaux.

### Essai 4 — Injection terminal via le champ `scp` du JWT lu au vault (`status`) — PROUVÉ
vault renvoyant `mailclient.t1.oauth_token` = JWT forgé dont le payload contient `"scp":"Mail.Read \u001b]52;c;RXhmaWwvcmVzc2lvbnM=\u0007\u001b]8;;http://evil.example\u0007OSC8\u001b]8;;\u0007"` (échappé JSON valide, donc accepté par serde) :
```
$ mozaic-broker status t1 | cat -v
  jwt exp  : 4102444800 (2100-01-01 00:00:00 UTC)
  scopes   : Mail.Read ^[]52;c;RXhmaWwvcmVzc2lvbnM=^G^[]8;;http://evil.example^GOSC8^[]8;;^G
lignes avec ESC: 1   (INJECTION ESC CONFIRMÉE dans status via scp du JWT du vault)
```
`token::infos_affichage` décode le payload sans vérification et `cmd_status` affiche `scp` sans `assainir_texte` (src/cli.rs ~430). Un vault qui ment / une entrée oauth_token écrite par un autre outil injecte dans le terminal.

### Essai 5 — `vault_prefix` hostile : écrasement et suppression de clé vault arbitraire — PROUVÉ (bloquant)
comptes.json : compte `evil1` (id valide) avec `"vault_prefix": "mailclient.victime"`, vault contenant déjà `mailclient.victime.oauth_token` = TOKEN-DE-LA-VICTIME et `mailclient.victime.client_id` :
```
$ mozaic-broker login evil1   → rc=0
vault_calls.log: {"outil": "vault.set", "args": {"nom": "mailclient.victime.oauth_token",
  "valeur": "{\"access_token\":\"CANARY-TOKEN-7f3d9a2b\",…}"}}
→ mailclient.victime.oauth_token contient CANARY (token du compte evil1) : True   (écrasement, rc=0, sans avertissement)
$ mozaic-broker logout evil1  → rc=0, « OK 1 secret(s) supprimé(s) du vault pour 'evil1' »
→ clés restantes: ['mailclient.evil1.client_id', 'mailclient.t1.client_id', 'mailclient.t1.oauth_token']
→ mailclient.victime.oauth_token SUPPRIMÉE
```
`comptes::id_valide` existe et est appliquée à l'`id` saisi en CLI (src/cli.rs:175), mais **jamais au `vault_prefix`** lu dans comptes.json (src/cli.rs:198, utilisé tel quel pour `{prefix}.client_id`, `{prefix}.oauth_token` en set/delete/get). Aucune vérification que le prefix vaut `mailclient.<id>`.

### Essai 6 — Freeze indéfini si un descendant du helper tient stdout après sa mort — PROUVÉ
helper externe (MOZAIC_BROKER_HELPER) qui fait `subprocess.Popen(["sleep","60"])` (hérite stdout), imprime un token JSON valide, puis `exit 0` :
```
$ time timeout 8 mozaic-broker login t1   → rc=124 (tué par timeout)
8.026 total, 0% cpu — le CLI est resté figé 8 s alors que le helper avait quitté avec un token valide
```
Cause : `spawn_helper` (src/broker.rs) boucle sur `try_wait` avec deadline 300 s, mais après la mort du process fait `rx_out.recv()` / `rx_err.recv()` **sans aucun timeout** — si un descendant garde le pipe ouvert, `lire_borne` ne voit jamais EOF et le CLI bloque indéfiniment. Le timeout de 300 s ne couvre que le process vivant, pas la lecture des pipes.

### Essai 7 — Balayage canary (risques #4 et #9) — RÉFUTÉ
helper renvoyant `access_token = CANARY-TOKEN-7f3d9a2b`, commandes `login t1`, `status t1`, `status`, `list`, `refresh t1`, `logout t1`, `doctor`, `help`, `bogus` :
```
$ grep -a -c "CANARY" all_out.txt → 0   (CANARY ABSENTE de toutes les sorties CLI)
$ grep -a "vault.set" vault_calls.log → {"nom": "mailclient.t1.oauth_token", "valeur": "…CANARY-TOKEN-7f3d9a2b…"}
```
Le token n'apparaît dans aucune sortie stdout/stderr du CLI ; son seul débouché est le `vault.set` (stdin JSON-RPC, jamais argv ni log).

### Essai 8 — Helper compromis exfiltrant via stderr (risque #1) — RÉFUTÉ
helper écrivant sur stderr `EXFIL-CANARY-7f3d9a2b secret…`, une séquence OSC 52, puis `MOZAIC_BROKER_ERR {"code":15,"error":"AADSTS50076"}`, exit 15 :
```
$ mozaic-broker login t1 | cat -v   → rc=1
erreur: helper login a échoué (code 15): AADSTS50076
OK: texte libre du helper NON affiché ; OK: aucun ESC affiché
```
Seul le champ `error` de la dernière ligne structurée est affiché (`extraire_erreur_structuree`, assaini + plafonné à 64 car.) ; le texte libre et stdout du helper ne sont jamais réimprimés.

### Essai 9 — rc≠0 + token, et expires_in énorme (risques #2 et #6) — RÉFUTÉS
```
helper exit 3 MAIS stdout = token valide → rc=1, « erreur: helper login a renvoyé un token mais a quitté avec le code 3 — refusé », canary non affichée
helper exit 0 avec "expires_in":18446744073709551615 → rc=0, « OK token stocké … valide 43199 min » (clamp 30 j − 60 min, aucune panic ; checked_add + min(EXPIRES_IN_MAX_TOKEN))
```
(stdout fermé sans JSON / JSON invalide déjà couverts par e2e_fail_closed, 25/25 ok.)

### Essai 10 — comptes.json corrompu / provider gmail / tenant hostile / id traversal / scope contrôle (risques #5 et #7) — RÉFUTÉS (sauf vault_prefix, essai 5)
```
comptes.json illisible/invalide → « erreur: comptes.json invalide (…): expected value at line 1 column 1 », rc=1 (fail-closed, contenu non réimprimé)
login g1 (gmail)              → « erreur: le compte 'g1' est gmail — le broker SSO ne vaut que pour office365 », rc=1
login t9, tenant "../evil\n.com" ou "evil\n.com" (client_id présent au vault) → « erreur: tenant invalide (a-z 0-9 - . uniquement) » ; helper jamais spawné (helper_argv.log vide)
status ../../etc              → « erreur: id '../../etc' invalide »
MOZAIC_BROKER_SCOPE avec \n   → « erreur: scope invalide (vide ou caractères de contrôle) » avant spawn
client_id exotique en --client-id → refusé par valider_client_id avant spawn (unité + e2e_tenant_et_client_id_explicite)
```
Spawn en argv sans shell (`Command::new`), donc pas d'injection de commande via account/client_id/scope.

## Failles PROUVÉES

### Bloquant
- **B1 — `vault_prefix` de comptes.json jamais validé → écrasement / suppression silencieuse de n'importe quelle clé du vault.** Repro : essai 5 ci-dessus. `login`/`refresh` écrivent `{prefix}.oauth_token` et `logout` supprime cette clé pour un prefix quelconque (`mailclient.victime.oauth_token` écrasée puis supprimée, rc=0, aucun avertissement). Panne plausible en usage normal (comptes.json édité à la main, prefix oublié/doubonné lors d'un copier-coller de compte → le token d'un autre compte est écrasé puis consommé tel quel par mozaic-mailclient) et trou ouvert par un comptes.json corrompu/hostile (risque #5 de la demande). Correction : valider le prefix (`id_valide`, voire `prefix == format!("mailclient.{id}")`) dans `trouver_compte_o365` avant tout usage vault.

### Notes
- **N1 — Injection terminal (OSC 52 / OSC 8) via `id` et `email` de comptes.json**, affichés bruts dans `list`, `status` et `login` (essai 3). Viole la règle du dépôt « tout texte d'origine externe est assaini avant affichage » (src/texte.rs) — comptes.json est un fichier externe. Correction : `assainir_texte` sur id/email à l'affichage.
- **N2 — Injection terminal via le champ `scp` du JWT lu au vault**, affiché brut dans `status` (essai 4). Le « vault qui ment » (risque #8) injecte dans le terminal via ce champ. Correction : assainir `scp` (et tout champ affiché issu du JWT).
- **N3 — Freeze indéfini de `spawn_helper`** si un descendant du helper garde stdout/stderr ouvert après sa mort : `rx_out.recv()`/`rx_err.recv()` sans timeout (essai 6, rc=124). Le timeout 300 s ne couvre que `try_wait`. Non démontré en usage normal (pas de login réel), mais `login` interactif ouvre Company Portal / un navigateur via msal. Correction : `recv_timeout` sur les deux canaux après la mort du process.
- **N4 — Timeout helper de 300 s** : un helper bloqué fige le CLI 5 minutes avant le kill (risque #6 partiellement couvert : le process est tué, pas les lecteurs de pipes, voir N3).
- **N5 — Divers** : `texte::nettoyer_erreur` n'est jamais appelé (code mort) ; `version_msal_ok("2.0.0")` renvoie true alors que la contrainte documentée est `msal[broker]>=1.31,<2` (doctor accepte une version hors plage) ; commande inconnue / argument inattendu réimpriment l'argv de l'utilisateur brut (self-injection, source locale uniquement) ; `Vault::appeler` boucle sans timeout global si le vault spamme des réponses avec d'autres id (vault supposé de confiance).

## Risques de la demande : bilan
1. Helper compromis exfiltrant via stderr/stdout → RÉFUTÉ (essai 8). 2. Overflow/panic expires_in → RÉFUTÉ (essai 9 + test unitaire 2^63/u64::MAX). 3. Injection terminal via helper/vault → RÉFUTÉE pour helper et stderr du vault ; PROUVÉE via comptes.json (N1) et scp du JWT (N2). 4. Fuite canary CLI → RÉFUTÉE (essai 7, 0 occurrence). 5. comptes.json corrompu/hostile → id/tenant/provider/JSON couverts (essai 10) ; **vault_prefix non couvert → B1**. 6. Helper stdout fermé/JSON invalide/rc≠0+token/timeout → RÉFUTÉS (e2e + essai 9) ; freeze descendant → N3. 7. client_id/account/scope hostiles en argv → RÉFUTÉS (validation avant spawn, pas de shell). 8. Vault qui ment → couvert sauf affichage brut de `scp` → N2. 9. Token logué → RÉFUTÉ (essai 7).

Verdict : remonter à l'étape 2 (code) — B1 bloquante (valider `vault_prefix` avant tout usage vault) ; corriger aussi N1/N2 (assainir id/email/scp à l'affichage) et N3 (recv_timeout sur les pipes du helper) avant de repasser l'étape 3 puis 4
