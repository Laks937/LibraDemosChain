# Changelog - Authentification LibraDemosChain

## 2026-05-27 - Auth v2

- Remplacement du stockage demo par un schema `schema_version: 2`.
- Inscription/connexion classique fonctionnelles avec PBKDF2-HMAC-SHA256, salt aleatoire et comparaison constante.
- Sessions courtes stockees cote navigateur avec expiration et nettoyage.
- Flux ZK KYC local:
  - cle ECDSA P-256 generee via WebCrypto;
  - cle privee chiffree par AES-256-GCM;
  - coffre KYC chiffre avec PBKDF2 + AES-GCM;
  - commitment KYC SHA-256 et claims publics minimaux;
  - challenge signe au login sans stocker le mot de passe ZK.
- Correction des onglets `auth.html`: plus de dependance a `event` global, separation des vues principales et vues ZK.
- Ajout de feedback UI sans `alert()`, jauge de force de mot de passe et messages d'erreur/succes.
- Mise a jour de `auth-test.js`: tests register/login, validation, chiffrement, ZK KYC et sessions.
- Nettoyage de `auth.json`, `EXAMPLE_AUTH_DATA.json`, `README.md` et `AUTH_INDEX.html`.
- Ajout de `ZK_KYC_DEV_BRIEF.md`, aligne avec `WHITEPAPER_MVP.md` et `WHITEPAPER_OLD.md`.

## Limite connue

Le KYC ZK actuel est une demo locale a divulgation minimale. Pour une production reelle, il faut un backend/verifier, un fournisseur KYC qualifie, des preuves zero knowledge auditables, HTTPS, rate limiting et stockage serveur securise.
