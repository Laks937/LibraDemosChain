# LibraDemosChain

## Authentification

Ouvrir `auth.html` depuis `http://localhost/LibraDemosChain/auth.html`.

Le prototype inclut:

- Connexion / inscription classique avec PBKDF2-HMAC-SHA256, salt aleatoire et sessions courtes.
- Flux ZK KYC local avec cle privee ECDSA P-256 chiffree en AES-256-GCM.
- Coffre KYC chiffre: nom, date de naissance et reference document ne sont pas stockes en clair.
- Claims publics minimaux: majorite, groupe de pays et attestation document.
- Tests navigateur: ouvrir la console sur `auth.html`, puis lancer `await runAllTests()`.
- Brief pour le developpeur MVP web: `ZK_KYC_DEV_BRIEF.md`.
- Sources vision a garder ouvertes pour le redesign web: `WHITEPAPER_MVP.md` pour l'etat actuel prudent, `WHITEPAPER_OLD.md` pour la vision long terme/legacy.

Limite importante: ce projet est une demo front-end. Pour la production, il faut un backend, HTTPS, rate limiting, stockage serveur controle, verification KYC par fournisseur qualifie et vraies preuves zero knowledge cote verifier.
