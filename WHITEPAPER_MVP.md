# Whitepaper MVP - LibraDemosChain

- **Version** : 2026-05-22
- **Statut global** : MVP démo/privé utilisable - `PUBLIC_BETA_STATUS = BLOCKED`

- **Auteur** : LibraDemos Team, synthèse basée sur `full_mvp_audit.md` mis à jour le 2026-05-22.
- **Licence documentaire** : documentation ouverte sous CC-BY-SA 4.0, sans conseil juridique, financier, institutionnel ou électoral.

---

## Résumé Exécutif

**LibraDemosChain** est un protocole civique expérimental conçu pour rendre la participation démocratique plus auditable, contestable et lisible, sans remplacer la souveraineté humaine par une infrastructure technique.

**Objectif fondateur** : permettre, dans un environnement contrôlé, à des participants éligibles de proposer, débattre et voter de manière vérifiable, avec séparation des pouvoirs, minimisation des données, recours humain, droit de sortie et mémoire auditable.

**Statut actuel au 2026-05-22** : le MVP est utilisable en démonstration locale/privée. Il n'est pas autorisé pour une bêta publique ouverte, une production institutionnelle, une gouvernance réelle, un mainnet ou un usage financier réel.

**Points forts vérifiés par l'audit** :
- Stack Docker démo de 9 services validée en loopback.
- Web/BFF Next.js compile, typecheck, build et répond avec `9/9` services online.
- 11 crates Rust détectées passent `cargo check`.
- Tests critiques Chain, Investigation, NEOMA, Shared et DAO passants.
- Specs OpenAPI valides comme JSON.
- Onboarding civique A12.6 implémenté avec 11 écrans, safety orientation, Academy, vote fictif et principe `skip != validation`.
- Public Integrity avec 12 pays `minimum_verified`, portraits crédit/licence, CV, organigrammes et carte de connaissance read-only.
- Runtime Chain CometBFT Rust-backed avec blocs vides no-op, transactions canoniques, critical events, receipts, replay déterministe, batch export et light client/evidence.
- Privacy/RGPD runtime V1 avec access/export/correction/erasure-request/anonymize/retention, connecteurs natifs et mitigation correlation V1.
- Auth durci avec révocation, revalidation périodique, rôles runtime, dispatch du statut civique vers Chain et source institutionnelle V1 à quorum.
- Couche constitutionnelle draft avec 16 invariants, évolution lente, claims interdits, escalades inter-couches, system map et failure modes.
- Corpus Whitepaper contrôlé : le backup historique est classé `LEGACY_CONCEPTUAL_ARCHIVE` et ne peut servir qu'à formuler vision, hypothèses, recherche ou roadmap long terme.

**Bloqueurs publics non négociables** :
- Anti-Sybil / Proof-of-Personhood réel non prouvé par fournisseur externe audité.
- Payout, anchor de production, mainnet et argent réel non implémentés.
- RGPD public/legal non finalisé par revue humaine.
- Red team humaine A14 non exécutée.
- Revue juridique/institutionnelle A16 non signée.
- Couche constitutionnelle non ratifiée.
- Exploitation critique externe, audits externes et bug bounty non prouvés.
- Architecture privacy/identity encore à renforcer contre la corrélation forte.

**Verdict** : le MVP est solide pour une démo contrôlée et une préparation d'alpha fermée avec garde-fous. Il reste bloqué pour toute exposition publique ouverte.

---

## 1. Vision et Problème Traité

Les démocraties numériques font face à trois tensions :
- **Confiance** : les citoyens ne peuvent pas toujours vérifier les processus.
- **Légitimité** : la participation peut être faible, fragile ou capturée.
- **Auditabilité** : l'historique des décisions, preuves, contestations et corrections est souvent difficile à reconstruire.

LibraDemosChain propose une infrastructure civique hybride :
- **LibraID / Identity** : identité de démonstration, preuves techniques et gates anti-Sybil, mais pas encore preuve d'unicité humaine mondiale.
- **Privacy / RGPD** : minimisation, export, correction, anonymisation/retenue encadrée et mitigation correlation V1, sans promesse d'anonymat total ni de non-chaînabilité totale.
- **Chain** : preuves, receipts, checkpoints et replay déterministe pour vérifier les actions critiques.
- **NEOMA et ANIMA** : NEOMA aide l'analyse factuelle sourcée ; ANIMA agit comme boussole de cohérence consultative. Aucun des deux ne décide.
- **Constitutional Layer** : invariants, claims interdits, droit de sortie, évolution lente, escalation fail-closed et ratification encore manquante.

Le protocole refuse le messianisme technologique : il peut assister une communauté politique, mais il ne devient jamais la source de légitimité.

---

## 2. Architecture Globale

La carte actuelle formalise 10 couches majeures, toutes bornées par des limites de claim public :

1. **Constitutional** : 16 invariants, transitions bloquées, ratification non faite.
2. **Governance** : décide selon les règles humaines ; ne s'exécute pas automatiquement.
3. **Identity** : LibraID, statuts civiques, gates anti-Sybil ; Proof-of-Personhood réel non prouvé.
4. **Memory** : préservation des enregistrements canoniques, historique, preuves et contestabilité.
5. **Economic** : rewards sandbox, hold, appeal, reversal, preuve testnet faucet-only ; aucun token réel.
6. **Investigation** : Public Integrity, revue humaine, droit de réponse, absence de score ou verdict automatique.
7. **AI** : NEOMA analyse, ANIMA protège la cohérence ; aucun pouvoir décisionnel.
8. **Security** : hardening Docker, OpSec, révocation, CORS/proxy, backup/restore local, Adversarial Audit Lab draft et Hackathon Framework sandbox-only pour cadrer le hacking éthique autorisé.
9. **Archive** : mémoire documentaire, Whitepaper Engine et RoadMap Engine en check-only.
10. **Education** : onboarding civique, Academy, compréhension progressive avant pouvoir.

Les invariants constitutionnels incluent notamment `HUMAN_SOVEREIGNTY`, `PERMANENT_AUDITABILITY`, `HISTORY_IMMUTABILITY`, `PRIVACY_BY_DEFAULT`, `FAIL_CLOSED`, `SEPARATION_OF_POWERS`, `LEGITIMATE_FORKABILITY`, `CORE_MINIMALISM` et `RIGHT_TO_EXIT`.

La matrice inter-couches impose une politique de refus par défaut : une couche ne peut pas transférer son autorité à une autre sans contrat explicite, preuve, auditabilité et possibilité de contestation.

---

## 3. Fonctionnalités Démontrées

### 3.1 Onboarding civique A12.6

- 11 écrans progressifs : langue, safety orientation, Academy, démocratie, LibraDemosChain simple, vote fictif, ANIMA, NEOMA, LibraID demo, intention/profil et entrée citoyenne.
- `comprehension_before_power` et `skip != validation`.
- Aucun vote réel, aucun scoring, aucun pouvoir civique réel durant l'onboarding.
- Validation navigateur locale desktop/mobile, sans redesign global du produit.

### 3.2 Public Integrity

- 12 pays en `minimum_verified` : Argentine, Brésil, France, États-Unis, Canada, Royaume-Uni, Allemagne, Inde, Espagne, Italie, Japon et Australie.
- Trois profils minimum par pays, sources institutionnelles/publiques, portraits réutilisables avec crédit/licence, CV, organigramme et carte de connaissance.
- Publication bloquée tant que portrait, source, licence et revue démo ne sont pas satisfaits.
- Aucun score personnel, aucun verdict automatique, aucune allégation sensible non revue.
- Les autres pays/observateurs restent en état fail-closed ou à sourcer.

### 3.3 Chain runtime

- Blocs vides traités comme no-op.
- Transactions canoniques produisant critical events et receipts.
- Multi-tx blocks, deterministic replay, cross-node replay, batch export et recovery drills.
- Light client simulation et evidence-integrated verification.
- Ancrage externe public, vérification externe indépendante et mainnet restent non actifs.

### 3.4 Privacy et RGPD runtime V1

- Routes d'accès/export, correction, erasure-request, anonymize et retention/run.
- Connecteurs natifs read/write/apply-reviewed pour Auth/session, LibraID, Chain/Gouvernance, Investigation, NEOMA, Economy, Media Studio et Monitoring.
- Preuve browser-local cross-device limitée au navigateur courant.
- Mitigation correlation V1 : inventaire des identifiants corrélables, hashing/minimisation et réduction des jointures inutiles.
- Limite explicite : pas de garantie d'anonymat total, pas de non-chaînabilité totale, revue juridique encore requise.

### 3.5 Auth et gouvernance institutionnelle V1

- Sessions signées avec révocation, restore et revalidation périodique LibraID.
- Rôles runtime `media_admin`, `privacy_admin` et `admin`.
- Source institutionnelle à quorum pour changements de rôles/révocations critiques.
- Dispatch du statut civique vers Chain pour bloquer votes, rewards et contributions actives tout en préservant recours et droit de réponse.
- Signataires réels/hardware-backed, mandats et workflows d'appel restent à valider humainement.

---

## 4. Limites et Risques Critiques

- **Anti-Sybil** : les tests exécutables montrent et bloquent des scénarios multi-identités, mais l'unicité humaine réelle reste non prouvée.
- **Privacy/identity** : le runtime RGPD existe, mais les risques de corrélation et la revue juridique restent bloquants.
- **Payout/token** : la preuve A10 est sandbox/testnet faucet-only ; aucun paiement réel, aucun mainnet, aucun settlement financier.
- **Investigation/Public Integrity** : module socialement et juridiquement sensible ; droit de réponse et revue humaine indispensables.
- **IA** : NEOMA et ANIMA sont non décisionnels, mais une red team IA/manipulation reste nécessaire.
- **Constitution** : draft non ratifié, sans mandat institutionnel et sans autorité publique.
- **Opérations critiques** : hardening et backup locaux solides, Adversarial Audit Lab et Hackathon Framework documentés, mais exploitation hébergée, audits externes exécutés, supervision et bug bounty actif restent à faire. Les hackathons publics ne donnent aucun accès libre au protocole.

---

## 5. Trajectoire de Légitimité

1. **Démo locale/privée** : statut actuel, utilisable avec avertissements.
2. **Alpha fermée** : possible seulement avec invités, brief, consentement, allowlist, claims UI vérifiés, journal d'observation et droit d'arrêt opérateur.
3. **Bêta publique limitée** : bloquée tant que A07 réel, A13 juridique, A14 humain, A16 signé, ratification constitutionnelle et exploitation production ne sont pas terminés.
4. **Bêta publique ouverte** : bloquée tant que scalabilité, audits externes, bug bounty, anti-Sybil crypto/legal et résilience d'exploitation ne sont pas prouvés.

Principe : refuser d'ouvrir trop tôt est une exigence de sécurité civique, pas un retard cosmétique.

---

## 6. Upgrade MVP Courant Inspiré du Backup

Le document `docs/WHITEPAPER_BACKUP.md` contient des idées ambitieuses utiles, mais il n'est pas une preuve d'état actuel. Pour le MVP, son meilleur apport est une **discipline de maturité** : résilience institutionnelle, contrôle de l'IA, inclusion, droit de sortie, mémoire collective, transparence des échecs et rythme démocratique lent.

La règle d'intégration est stricte : une idée du backup peut devenir une piste MVP seulement si elle réduit un risque vérifié, clarifie le parcours citoyen canonique ou prépare une preuve testable. Elle ne peut pas déverrouiller une bêta publique, ratifier une gouvernance, créer un pouvoir IA, activer un token réel, prouver une conformité juridique ou transformer une ambition en fait.

### 6.1 Ce qui peut monter maintenant dans le MVP

| Idée forte du backup | Traduction MVP actuelle | Preuve requise avant claim plus fort |
|---|---|---|
| Institution vivante et résiliente | Garder les 10 couches séparées, avec interactions explicites, fail-closed et contestation. | Gates de boundaries, escalades et failure modes toujours passants. |
| Mémoire collective | Utiliser History, Archive, Whitepaper Engine et RoadMap Engine comme mémoire documentaire check-only. | Exports, hashes, source trace et absence de mutation silencieuse. |
| IA contrôlable | Maintenir la séparation `NEOMA analyse. ANIMA protège la cohérence.` | Gate ANIMA/NEOMA, red team humaine A14 et contestabilité visible. |
| Inclusion universelle | Continuer la simplification cognitive : onboarding, Academy, langage simple, statut démo/sandbox/read-only. | Sessions alpha observées, mesure de confusion/fatigue et revue humaine. |
| Droit de sortie | Rendre le retrait, l'export et les limites de rétention compréhensibles dès l'alpha. | Tests privacy/export, revue A13/A16 et runbook opérateur. |
| Transparence des échecs | Documenter incidents, mauvaises hypothèses, limites et corrections sans storytelling défensif. | Journal d'audit, retrospectives et blocage si incident critique non documenté. |
| Évolution lente | Transformer les grandes idées en backlog sourcé, non contraignant et non automatique. | RoadMap Engine, blockers visibles et décision humaine ultérieure. |

### 6.2 Ce qui reste vision non promouvable

Restent explicitement hors état MVP courant : DAO publiques mondiales, mainnet, tokens réels, payouts, reconnaissance légale, conformité certifiée, NEOMA comme arbitre de vérité, sanctions automatiques, révocation réelle d'élus, adoption massive, métriques économiques, infrastructure planétaire, vote institutionnel ou gouvernance contraignante.

Ces éléments peuvent rester dans la vision longue, mais seulement avec les libellés `hypothèse`, `recherche`, `roadmap long terme`, `concept à auditer` ou `non implémenté`.

### 6.3 Prochaine montée de maturité

La prochaine étape saine du MVP n'est pas d'ajouter de nouvelles promesses. Elle consiste à prouver la boucle citoyenne canonique :

```txt
Entrer -> Comprendre -> Participer -> Débattre -> Proposer -> Voter ou simuler -> Auditer -> Archiver
```

Les priorités deviennent donc :
- relier chaque écran important à une étape visible de cette boucle ;
- exécuter des sessions alpha humaines avec observation de confusion, fatigue, confiance et perception d'autorité ;
- garder NEOMA et ANIMA consultatifs, contestables et séparés ;
- renforcer privacy/identity avant toute extension de vote ou reward ;
- rendre l'export, le retrait et les limites de conservation aussi visibles que les fonctionnalités ;
- convertir les idées du backup en tests, gates ou questions de recherche plutôt qu'en slogans.

---

## 7. Sources et Trace

Ce whitepaper est une synthèse documentaire. Les claims principaux doivent rester rattachés aux sources suivantes :

- `mvp/audit_reports/full_mvp_audit.md`
- `mvp/docs/whitepaper_mvp.md`
- `docs/WHITEPAPER_BACKUP.md` (`LEGACY_CONCEPTUAL_ARCHIVE`, vision/hypothèses seulement)
- `mvp/LibraDemos History/Whitepaper Engine/README.md`
- `mvp/LibraDemos History/Whitepaper Engine/whitepaper_engine_registry.json`
- `mvp/audit_reports/history_whitepaper_engine/WHITEPAPER_ENGINE_SOURCE_CORPUS_REPORT.md`
- `mvp/audit_reports/full_project_protocol/CANONICAL_CITIZEN_JOURNEY.md`
- `mvp/audit_reports/full_project_protocol/ANIMA_NEOMA_BOUNDARY_GATE.md`
- `mvp/audit_reports/layer_boundaries/GLOBAL_LAYER_BOUNDARIES.md`
- `mvp/audit_reports/layer_boundaries/layer_interaction_matrix/LAYER_INTERACTION_MATRIX.md`
- `mvp/audit_reports/constitutional_layer/CONSTITUTIONAL_LAYER_DRAFT.md`
- `mvp/audit_reports/A13_privacy_gdpr/CORRELATION_MITIGATION_REPORT.md`

Le Whitepaper Engine est lui-même `DRAFT_SUBMODULE`, `runtime OFF`, `DOCUMENTATION_CHECK_ONLY` et ne publie, ne ratifie, ne gouverne, ne conseille juridiquement et ne débloque aucune bêta publique.

---

## 8. Conclusion

LibraDemosChain est une expérience civique sérieuse, techniquement avancée pour une démo contrôlée, mais volontairement retenue. Sa valeur actuelle tient autant à ses preuves locales qu'à sa capacité à nommer clairement ce qui n'est pas encore prouvé.

Les prochaines priorités sont : prouver la boucle citoyenne canonique en alpha contrôlée, exécuter A14 avec humains, exécuter A16 avec signoffs nommés, ratifier la couche constitutionnelle seulement après preuves signées, brancher des signataires institutionnels réels, renforcer privacy/identity contre la corrélation, intégrer un Proof-of-Personhood externe audité et remplacer la preuve payout sandbox par une solution production uniquement après validation juridique/financière.

**Vous explorez un environnement civique expérimental, progressif et sans conséquence réelle.**

---

## Annexes

- Audit intégral complet : `full_mvp_audit.md`
- Constitutional Layer et 16 invariants
- Rapports A07 à A16
- Runbooks techniques et recovery drills
- Contrats runtime et OpenAPI
- Whitepaper Engine et RoadMap Engine, tous deux check-only
- Upgrade MVP courant inspiré du backup, sans promotion de claims legacy

- **Date** : 22 mai 2026
- **Version** : MVP Audit 2026-05-22

---

*Ce whitepaper est un document vivant. Toute avancée significative doit mettre à jour l'audit source et cette synthèse.*
