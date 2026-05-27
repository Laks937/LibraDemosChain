# Brief dev - ZK-KYC LibraDemosChain

## Alignement whitepaper

Ce brief est aligne avec `WHITEPAPER_MVP.md` et `WHITEPAPER_OLD.md`.

- `WHITEPAPER_MVP.md` est la source prudente pour l'etat actuel: le MVP reste demo locale/privee, le Proof-of-Personhood reel n'est pas encore prouve par un fournisseur externe audite, et la privacy/identity doit etre renforcee contre la correlation avant toute beta publique.
- `WHITEPAPER_OLD.md` sert d'archive conceptuelle: il decrit la vision LibraID, l'identite souveraine, FranceConnect/eIDAS, les niveaux de validation et le ZK-KYC renforce. Ces idees doivent etre reprises comme architecture cible, pas comme preuve deja operationnelle.
- Regle produit: ne jamais transformer une ambition en claim public. Utiliser les libelles `demo`, `architecture cible`, `module en preparation`, `a auditer`, `non implemente` tant que les preuves externes ne sont pas signees.

## Idee centrale

Le ZK-KYC ne veut pas dire "mettre la carte d'identite sur la blockchain". C'est l'inverse: les documents sensibles restent off-chain, dans un flux KYC securise et audite. LibraDemosChain ne doit verifier qu'une preuve cryptographique minimale:

- la personne a passe une politique KYC reconnue;
- elle est unique dans un contexte donne;
- elle est eligible selon les regles du pays/module;
- sa credential n'est pas expiree ni revoquee;
- aucune donnee brute comme nom, adresse, visage, voix ou numero de document n'est revelee au site.

## Flux concret attendu

1. L'utilisateur choisit son pays.
2. Le front charge une politique KYC par pays: documents acceptes, justificatif de domicile requis ou non, age legal, residence/citoyennete, duree de validite, issuer accepte.
3. Exemple France: justificatif de domicile + carte d'identite ou passeport ou permis, et titre de sejour selon le cas.
4. L'utilisateur passe dans un flow securise provider/wallet: scan document, justificatif adresse, selfie video, mouvements visage/clignement, challenge vocal si le niveau d'assurance le demande.
5. Le provider verifie authenticite document, correspondance visage/document, preuve de vie, adresse, unicite, expiration, sanctions/revocation si applicable.
6. Le provider ne renvoie pas les documents bruts au front LibraDemosChain. Il emet une verifiable credential signee.
7. Le wallet/prover genere une preuve ZK du type: "je possede une credential valide d'un issuer reconnu pour cette policy".
8. Le verifier LibraDemosChain valide la preuve et stocke seulement un statut minimal.

Dans le vocabulaire LibraDemosChain, ce module appartient a **LibraID / Identity** et sert les gates anti-Sybil sans devenir la source de legitimite politique. La souverainete humaine, le recours, l'export, le retrait et le droit de sortie restent prioritaires.

Exemple de statut stockable:

```json
{
  "verified_human": true,
  "country_policy": "FR",
  "assurance_level": "kyc_liveness_document_address_v1",
  "issuer": "approved_issuer_id",
  "expiry": "2027-05-27T00:00:00Z",
  "nullifier": "context_bound_nullifier"
}
```

## Donnees interdites cote frontend applicatif

Le site Next.js/Vue/React ne doit jamais traiter directement ces elements comme de simples uploads:

- scan de passeport, carte d'identite, permis ou titre de sejour;
- justificatif de domicile brut;
- selfie video, empreinte faciale, voix ou donnees de mouvement;
- numero complet de document;
- images stockees sur chain, IPFS public, analytics, Sentry/logs, CDN non maitrise.

Ces donnees doivent rester dans le flow du provider KYC/identity wallet, avec consentement, chiffrement, retention maitrisee, minimisation des logs et suppression conforme.

## Policies internationales

LibraDemosChain est international, donc la logique doit etre data-driven:

```json
{
  "FR": {
    "min_age": 18,
    "address_proof_required": true,
    "accepted_documents": ["national_id", "passport", "driving_licence", "residence_permit"],
    "liveness": ["video_face", "head_movement"],
    "voice_challenge": "optional_high_assurance",
    "credential_validity_days": 365
  },
  "US": {
    "min_age": 18,
    "address_proof_required": "state_or_module_dependent",
    "accepted_documents": ["passport", "driving_licence", "state_id"],
    "liveness": ["video_face", "head_movement"],
    "credential_validity_days": 365
  }
}
```

Le front doit afficher les exigences selon `country_policy`, mais la decision finale appartient au verifier/provider, pas au navigateur.

Le modele peut reprendre les niveaux du whitepaper historique, en les rendant testables:

- `basic`: cle cryptographique + profil demo, aucun pouvoir civique reel;
- `standard`: document + biometrie provider, usage alpha limite;
- `enhanced`: KYC certifie + preuve ZK + issuer reconnu;
- `maximum`: identite gouvernementale/eIDAS/FranceConnect ou equivalent, audit et signoff humain.

Pour le MVP web, afficher seulement le niveau atteint et les limites associees. Ne pas afficher un score pseudo-scientifique du citoyen.

## Nullifiers

Le nullifier sert a empecher les doubles comptes, doubles votes ou doubles claims. Il doit etre lie au contexte:

- `vote:election_id`
- `reward:campaign_id`
- `membership:dao_id`

Il ne faut pas reutiliser le meme nullifier partout, sinon on cree un identifiant global traquant l'utilisateur.

## Role des technos

- Zero Knowledge / zk-SNARKs: prouver des proprietes sans reveler les donnees privees.
- Verifiable Credentials: porter l'attestation signee, permettre la divulgation selective et la verification d'issuer.
- ZKsync: utile pour verifier/ancrer des preuves a moindre cout sur une L2 Ethereum; pas un coffre KYC.
- Namada: utile pour etats ou transactions shielded; pas un stockage de documents.
- Anoma: interessant pour intents prives et interop future.
- Monero: reference de confidentialite transactionnelle; pas une solution KYC. Ne pas lier identite reelle et paiements prives sans revue juridique specialisee.

## MVP actuel vs cible production

Le MVP actuel de ce repo implemente une demo locale:

- cle privee chiffree AES-GCM;
- challenge signe ECDSA;
- coffre KYC local chiffre;
- commitment et claims publics minimaux.

Ce n'est pas encore un ZK-KYC production. Pour annoncer une beta publique, il faut ajouter:

- backend verifier;
- issuer KYC audite;
- verifiable credentials standards;
- circuits ZK ou SDK de preuve selective;
- registre d'issuers et revocation;
- policy engine pays par pays;
- AIPD/RGPD, consentement, retention, deletion;
- audit securite et legal.

Ce point correspond au blocage du `WHITEPAPER_MVP.md`: anti-Sybil/Proof-of-Personhood externe audite, revue juridique, privacy contre correlation, audits externes et signoffs restent non negociables.

## References de travail

- W3C Verifiable Credentials: https://www.w3.org/TR/vc-data-model/
- CNIL biometrie: https://www.cnil.fr/fr/biometrie
- CNIL AIPD: https://www.cnil.fr/fr/ce-quil-faut-savoir-sur-lanalyse-dimpact-relative-la-protection-des-donnees-aipd
- Identite numerique UE: https://commission.europa.eu/topics/digital-economy-and-society/european-digital-identity_en
- ZKsync docs: https://docs.zksync.io/
- Namada docs: https://docs.namada.net/
- Anoma tech stack: https://anoma.net/tech-stack
- Monero privacy FAQ: https://www.getmonero.org/get-started/faq/
