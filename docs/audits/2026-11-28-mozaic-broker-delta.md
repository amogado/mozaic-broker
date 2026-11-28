## Audit adverse — SHA 50441c506278ad4f23e763e525bb45b61361a834

Périmètre : origin/main@6273c7715a8c5120da754bb3a7823a4b83cf015b..50441c506278ad4f23e763e525bb45b61361a834 (delta + rejoue défauts publiés)

Ré-audit du delta mené le 2026-11-28 par l'auditeur adverse indépendant (modus-operandi étape 4, round 2). Le SHA 50441c5 a été extrait via `git archive` dans /tmp/audit-r2-src (le dépôt n'a pas été modifié ; working tree toujours sur 6273c77). Tous les bancs dans /tmp (faux vault MCP python avec FAUX_VAULT_FICHIER/FAUX_VAULT_LOG explicites, faux helper python via MOZAIC_BROKER_HELPER, comptes.json de test sous MAILCLIENT_ROOT=/tmp/audit-r2/root, CARGO_TARGET_DIR=/tmp/audit-target-r2). Aucun login réel contre Microsoft. 7 essais consommés.

## Bancs de re-vérification sur le nouveau SHA — conformes

1. `cargo test` → **28/28 ok** (20 unitaires + 8 e2e, dont les 3 nouveaux : `e2e_audit_b1_prefix_hostile_ne_touche_pas_la_cle_d_un_autre_compte`, `e2e_audit_n1_n2_pas_d_injection_terminal_depuis_comptes_ou_jwt`, `e2e_audit_n3_descendant_qui_garde_le_pipe_ne_bloque_pas`).
2. `cargo clippy --all-targets -- -D warnings` → clean ; `cargo fmt --check` → OK ; `gitleaks detect --source .` → `no leaks found`.

## Rejoue des 4 défauts publiés (binaire réel, pas seulement les tests e2e)

### B1 — vault_prefix hostile ciblant la clé d'un autre compte → CORRIGÉ
comptes.json : `evil1` avec `"vault_prefix": "mailclient.t1"` ; vault contenant `mailclient.t1.oauth_token = TOKEN-DE-T1-INTACT` :
```
$ mozaic-broker login evil1
erreur: vault_prefix 'mailclient.t1' incohérent pour le compte 'evil1' (attendu 'mailclient.evil1') — comptes.json à corriger   (rc=1)
$ mozaic-broker logout evil1   → même erreur, rc=1
vault_calls.log : AUCUN vault.set / vault.delete appelé (fichier de log jamais créé)
mailclient.t1.oauth_token = {"access_token": "TOKEN-DE-T1-INTACT", …} → INTACTE : True
```
`prefix_de` (src/cli.rs:185) exige `vault_prefix == "mailclient.<id>"` avec `id_valide(id)`, et est appelé dans `trouver_compte_o365`, `cmd_list`, `cmd_status`, `cmd_logout` — le refus a lieu **avant** tout appel vault (le log du faux vault le prouve).

### N1 — ESC dans id/email de comptes.json → CORRIGÉ
comptes.json avec `email` OSC 8 et `id` OSC 52 :
```
$ mozaic-broker list | cat -v
evil1  office365  a?]8;;http://evil.example?CLICK?]8;;?@b.com  vault_prefix invalide
esc?]52;c;Zm9vYmFy?id  office365  b@x.com                       vault_prefix invalide
$ mozaic-broker status | cat -v  → id/email avec ? à la place de ESC
lignes avec ESC: 0   → N1 CORRIGÉ (assainir_texte sur id/email dans list/status/login/refresh/logout)
```

### N2 — ESC dans le champ scp du JWT au vault → CORRIGÉ
vault avec `mailclient.t1.oauth_token` = JWT forgé dont le payload contient `"scp":"Mail.Read \u001b]52;c;…\u0007\u001b]8;;http://evil.example…"` :
```
$ mozaic-broker status t1 | cat -v
  scopes   : Mail.Read ?]52;c;RXhmaWwvcmVzc2lvbnM=??]8;;http://evil.example?OSC8?]8;;?
lignes avec ESC: 0   → N2 CORRIGÉ (assainir_texte(&scp), src/cli.rs:474)
```

### N3 — descendant du helper tenant stdout → CORRIGÉ
helper qui fait `subprocess.Popen(["sleep","60"])` (hérite stdout) puis imprime un token valide et exit 0 :
```
$ timeout 8 mozaic-broker login t1   → rc=0 en 4 s (vs rc=124 / freeze indéfini au round 1)
  OK token stocké au vault (mailclient.t1.oauth_token) — valide 58 min
```
`lire_borne` émet des chunks, `vider_borne` collecte avec `recv_timeout(2 s)` après la mort du process (2 s × 2 canaux ≈ 4 s), puis termine — plus de blocage indéfini. Vérification complémentaire : un helper écrivant son JSON en deux chunks espacés de 3 s fonctionne encore (rc=0 en 3 s) car le timeout ne s'applique qu'après la mort du process (les chunks sont bufferisés entre-temps) — pas de régression.

## Nouveaux essais de réfutation sur le delta — rien de bloquant

- **Balayage canary** (login/status/list/refresh/logout/doctor, helper rendant `CANARY-TOKEN-7f3d9a2b`) : `grep -c CANARY` sur toutes les sorties CLI → **0** ; la canary n'apparaît que dans le `vault.set` du faux vault. Pas de fuite, token jamais logué.
- **Helper compromis exfiltrant via stderr** (canary + OSC 52 + texte libre + ligne structurée) → seule sortie : `erreur: helper login a échoué (code 15): AADSTS50076` ; 0 ESC, 0 texte libre.
- **rc=3 + token valide** → « refusé », rc=1. **expires_in = u64::MAX** → clamp 30 j (43199 min), rc=0, pas de panic.
- **Cas hostiles** : comptes.json invalide → erreur nommée rc=1 ; provider gmail → refusé ; id `../../etc` → refusé ; (tenant hostile couvert par e2e inchangé + `authority_depuis_tenant` non touché par le delta).
- **Régression delta (cosmétique, note)** : un compte **IMAP légitime** (`vault_prefix` absent) affiche désormais `vault_prefix invalide` dans `list` (avant : `mdp au vault`) — `cmd_list` envoie le `None` de `vault_prefix()` dans `prefix_de` qui rend Err. `status` et `logout` gèrent correctement le cas IMAP. Aucun impact sécurité, message trompeur seulement.

## Failles prouvées restantes

Aucune bloquante.

- **Note N4 (régression cosmétique du delta)** : `list` affiche « vault_prefix invalide » pour un compte IMAP normal (devrait être « mdp au vault ») — à corriger en distinguant `None` de `Some(p) != attendu` dans `cmd_list`.
- Notes reconduites du round 1, non traitées par le delta et toujours vraies : timeout helper 300 s (un helper bloqué fige le CLI 5 min avant kill) ; `nettoyer_erreur` code mort ; `version_msal_ok("2.0.0")` = true hors plage `<2` ; commande inconnue réimprime l'argv utilisateur brut (source locale).

Verdict : fusionner
