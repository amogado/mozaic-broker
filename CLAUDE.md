# CLAUDE.md — mozaic-broker

Projet neuf (2026-03, poste de Vincent). Tableau d'amorçage du modus-operandi :

| Question | Réponse |
|---|---|
| Commande test rouge/vert | `cargo test` (avec `CARGO_TARGET_DIR=/Users/amogado/repos/mozaic-worktrees/target-partage`, disque limité) |
| Compile hors poste | sans objet à ce jour (pas de CI/homa sur ce dépôt) |
| Déploiement / qui lance | sans objet à ce jour — livraison = push sur `amogado/mozaic-broker` (public) + `cargo install --path .` local |
| Hôte canonique de prod | sans objet à ce jour (outil local, pas de service) |
| Artefact identifiable | binaire `mozaic-broker` installé via `cargo install --path .` |
| Dette (tracker) | sans objet à ce jour — la spec `docs/specs/broker.md` §8 tient lieu de liste de sortie |
| Gestes irréversibles/externes | push sur le repo GitHub public ; test réel contre le tenant bivwak.com (réservé à Vincent, jamais lancé par l'agent) |
| Garde-fous | `gitleaks detect` avant chaque push ; `clippy -D warnings` + `fmt --check` + `cargo test` avant livraison |

Langage : Rust (défaut). Spec : `docs/specs/broker.md`. Contrat vault :
`mozaic-vault/src/mcp.rs`. Patterns copiés de `mozaic-auth` (vault.rs,
comptes.rs, token.rs, cli.rs, tests/e2e.rs).

Tarif : voie exploration à la naissance (dépôt neuf, un seul utilisateur,
aucun secret de tiers commité) — sortie prévue au premier push public, qui a
lieu le jour même.
