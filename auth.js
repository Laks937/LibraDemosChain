/**
 * LibraDemosChain authentication manager.
 *
 * Browser-only demo: WebCrypto is used for local password hashing, AES-GCM
 * private vault encryption and signed ZK-style challenges. Production auth/KYC
 * still needs a backend verifier, HTTPS, rate limiting and real ZK circuits.
 */

const LDC_AUTH_STORAGE_KEY = 'ldc_auth_v2';
const LDC_LEGACY_STORAGE_KEY = 'auth_data';
const LDC_AUTH_TOKEN_KEY = 'ldc_auth_token';

const DEFAULT_AUTH_CONFIG = {
    schema_version: 2,
    password_algorithm: 'PBKDF2-HMAC-SHA256',
    iterations: 600000,
    salt_size_bytes: 16,
    key_size_bits: 256,
    private_key_algorithm: 'AES-256-GCM',
    signature_algorithm: 'ECDSA-P256-SHA256',
    kyc_commitment_algorithm: 'SHA-256',
    session_duration_minutes: 60
};

const KYC_EVIDENCE_DB = 'ldc_kyc_evidence_v1';
const KYC_EVIDENCE_STORE = 'evidence';
const KYC_MAX_EVIDENCE_BYTES = 30 * 1024 * 1024;

const KYC_POLICIES = {
    FR: { name: 'France', country_group: 'EU', min_age: 18, address_proof_required: true, accepted_documents: ['national_id', 'passport', 'driving_licence', 'residence_permit'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    BE: { name: 'Belgique', country_group: 'EU', min_age: 18, address_proof_required: true, accepted_documents: ['national_id', 'passport', 'driving_licence'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    CH: { name: 'Suisse', country_group: 'EEA_CH', min_age: 18, address_proof_required: true, accepted_documents: ['national_id', 'passport', 'driving_licence'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    DE: { name: 'Allemagne', country_group: 'EU', min_age: 18, address_proof_required: true, accepted_documents: ['national_id', 'passport', 'driving_licence'], liveness_required: false, voice_challenge: 'none', credential_validity_days: 365 },
    ES: { name: 'Espagne', country_group: 'EU', min_age: 18, address_proof_required: true, accepted_documents: ['national_id', 'passport', 'driving_licence'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    IT: { name: 'Italie', country_group: 'EU', min_age: 18, address_proof_required: true, accepted_documents: ['national_id', 'passport', 'driving_licence'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    NL: { name: 'Pays-Bas', country_group: 'EU', min_age: 18, address_proof_required: true, accepted_documents: ['national_id', 'passport', 'driving_licence'], liveness_required: false, voice_challenge: 'none', credential_validity_days: 365 },
    PT: { name: 'Portugal', country_group: 'EU', min_age: 18, address_proof_required: true, accepted_documents: ['national_id', 'passport', 'driving_licence'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    CA: { name: 'Canada', country_group: 'OTHER', min_age: 18, address_proof_required: true, accepted_documents: ['passport', 'driving_licence', 'provincial_id'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    US: { name: 'États-Unis', country_group: 'OTHER', min_age: 18, address_proof_required: true, accepted_documents: ['passport', 'driving_licence', 'state_id'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    GB: { name: 'Royaume-Uni', country_group: 'OTHER', min_age: 18, address_proof_required: true, accepted_documents: ['passport', 'driving_licence'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    AU: { name: 'Australie', country_group: 'OTHER', min_age: 18, address_proof_required: true, accepted_documents: ['passport', 'driving_licence'], liveness_required: false, voice_challenge: 'none', credential_validity_days: 365 },
    JP: { name: 'Japon', country_group: 'OTHER', min_age: 18, address_proof_required: true, accepted_documents: ['passport', 'driving_licence', 'my_number_card'], liveness_required: false, voice_challenge: 'none', credential_validity_days: 365 },
    BR: { name: 'Brésil', country_group: 'OTHER', min_age: 18, address_proof_required: true, accepted_documents: ['passport', 'cpf', 'rg', 'driving_licence'], liveness_required: false, voice_challenge: 'optional', credential_validity_days: 365 },
    OTHER: { name: 'Autre', country_group: 'OTHER', min_age: 18, address_proof_required: true, accepted_documents: ['passport'], liveness_required: false, voice_challenge: 'none', credential_validity_days: 365 }
};

const ASSURANCE_LEVELS = {
    basic:    { label: 'Basique',   description: 'Clé cryptographique uniquement',           civic_access: 'none'          },
    standard: { label: 'Standard',  description: 'Document + preuve de domicile',            civic_access: 'read_only'     },
    enhanced: { label: 'Renforcé',  description: 'KYC complet + engagement biométrique',     civic_access: 'alpha_limited' },
    maximum:  { label: 'Maximum',   description: 'eIDAS / gouvernemental + auditeur humain', civic_access: 'full_demo'     }
};

class AuthenticationManager {
    constructor() {
        this.users = [];
        this.zkWallets = [];
        this.sessions = [];
        this.config = { ...DEFAULT_AUTH_CONFIG };
        this.legacyIterations = 100000;
        this.ready = this.loadAuthData();
    }

    async loadAuthData() {
        let data = null;

        try {
            data = this.readStoredData();

            if (!data && typeof fetch === 'function') {
                const response = await fetch('auth.json', { cache: 'no-store' });
                if (response.ok) {
                    data = await response.json();
                }
            }
        } catch (error) {
            console.warn('Impossible de charger les donnees auth:', error);
        }

        this.hydrate(data || {});
        this.pruneExpiredSessions();
        await this.saveAuthData();
    }

    readStoredData() {
        if (!this.hasLocalStorage()) return null;

        try {
            const current = localStorage.getItem(LDC_AUTH_STORAGE_KEY);
            if (current) return JSON.parse(current);

            const legacy = localStorage.getItem(LDC_LEGACY_STORAGE_KEY);
            if (legacy) return JSON.parse(legacy);
        } catch (error) {
            console.warn('Donnees auth corrompues, reinitialisation:', error);
            try {
                localStorage.removeItem(LDC_AUTH_STORAGE_KEY);
                localStorage.removeItem(LDC_LEGACY_STORAGE_KEY);
            } catch (_) {}
        }

        return null;
    }

    hydrate(data) {
        this.users = Array.isArray(data.users) ? data.users : [];
        this.zkWallets = Array.isArray(data.zk_wallets) ? data.zk_wallets : [];
        this.sessions = Array.isArray(data.sessions) ? data.sessions : [];
        this.legacyIterations = Number(data.config?.iterations) || 100000;
        this.config = {
            ...DEFAULT_AUTH_CONFIG,
            ...(data.config || {}),
            schema_version: 2,
            iterations: Math.max(Number(data.config?.iterations) || 0, DEFAULT_AUTH_CONFIG.iterations)
        };

        this.users = this.users.map(user => ({
            ...user,
            username_normalized: user.username_normalized || this.normalizeLoose(user.username),
            email_normalized: user.email_normalized || (user.email ? this.normalizeLoose(user.email) : null),
            is_active: user.is_active !== false
        }));

        this.zkWallets = this.zkWallets.map(wallet => ({
            ...wallet,
            zk_id_normalized: wallet.zk_id_normalized || this.normalizeLoose(wallet.zk_id || wallet.id),
            is_active: wallet.is_active !== false
        }));
    }

    async ensureReady() {
        await this.ready;
        this.assertCryptoAvailable();
    }

    assertCryptoAvailable() {
        if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
            throw new Error('WebCrypto indisponible. Utilisez HTTPS ou http://localhost.');
        }
    }

    hasLocalStorage() {
        try {
            return typeof localStorage !== 'undefined';
        } catch (error) {
            return false;
        }
    }

    getSessionStore() {
        try {
            if (typeof sessionStorage !== 'undefined') return sessionStorage;
            if (typeof localStorage !== 'undefined') return localStorage;
        } catch (error) {
            return null;
        }
        return null;
    }

    async saveAuthData() {
        const data = {
            schema_version: 2,
            users: this.users,
            zk_wallets: this.zkWallets,
            sessions: this.sessions,
            config: this.config,
            updated_at: new Date().toISOString()
        };

        if (!this.hasLocalStorage()) return data;

        try {
            const serialized = JSON.stringify(data);
            localStorage.setItem(LDC_AUTH_STORAGE_KEY, serialized);
            localStorage.setItem(LDC_LEGACY_STORAGE_KEY, serialized);
        } catch (error) {
            if (error.name === 'QuotaExceededError') {
                throw new Error('Stockage local plein. Liberez de l\'espace ou effacez les donnees du navigateur.');
            }
            console.error('Erreur sauvegarde auth:', error);
            throw new Error('Impossible de sauvegarder les donnees d\'authentification.');
        }

        return data;
    }

    async registerClassic(username, email, password, confirmPassword) {
        await this.ensureReady();

        const cleanUsername = this.normalizeDisplay(username);
        const usernameNormalized = this.normalizeLoose(cleanUsername);
        const emailNormalized = this.normalizeEmail(email);

        if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(cleanUsername)) {
            throw new Error('Nom utilisateur: 3 a 32 caracteres, lettres/chiffres/._- uniquement');
        }
        if (!emailNormalized || !this.validateEmail(emailNormalized)) {
            throw new Error('Email invalide');
        }
        if (password !== confirmPassword) {
            throw new Error('Les mots de passe ne correspondent pas');
        }
        this.assertPasswordPolicy(password);

        if (this.users.some(user =>
            this.normalizeLoose(user.username) === usernameNormalized ||
            this.normalizeLoose(user.email) === emailNormalized
        )) {
            throw new Error('Cet utilisateur ou cet email existe deja');
        }

        const user = {
            id: this.randomId('user'),
            username: cleanUsername,
            username_normalized: usernameNormalized,
            email: emailNormalized,
            email_normalized: emailNormalized,
            password_hash: await this.hashPassword(password),
            auth_method: 'classic',
            created_at: new Date().toISOString(),
            last_login: null,
            is_active: true
        };

        this.users.push(user);
        await this.saveAuthData();
        return this.publicUser(user);
    }

    async loginClassic(usernameOrEmail, password) {
        await this.ensureReady();

        const identifier = this.normalizeLoose(usernameOrEmail);
        const user = this.users.find(candidate =>
            candidate.auth_method === 'classic' &&
            candidate.is_active !== false &&
            (
                this.normalizeLoose(candidate.username) === identifier ||
                this.normalizeLoose(candidate.email) === identifier
            )
        );

        if (!user || !(await this.verifyPassword(password, user.password_hash))) {
            throw new Error('Identifiants invalides');
        }

        user.last_login = new Date().toISOString();
        const session = this.createSession(user.id, 'classic');
        await this.saveAuthData();

        return { user: this.publicUser(user), session };
    }

    async registerZK(zkIdentifier, password, kycPayload = {}) {
        await this.ensureReady();

        const zkId = this.normalizeDisplay(zkIdentifier);
        const zkIdNormalized = this.normalizeZkIdentifier(zkId);
        this.assertPasswordPolicy(password);

        if (!zkIdNormalized || zkIdNormalized.length < 8) {
            throw new Error('Identifiant ZK: minimum 8 caracteres');
        }
        if (this.users.some(user =>
            user.auth_method === 'zero_knowledge' &&
            (user.zk_id_normalized === zkIdNormalized || this.normalizeLoose(user.username) === `zk_${zkIdNormalized}`)
        )) {
            throw new Error('Cet identifiant ZK existe deja');
        }

        const walletId = this.randomId('zk_wallet');
        const userId = this.randomId('zk_user');
        const keyPair = await this.generateZKKeyPair();
        const publicFingerprint = await this.sha256Hex(keyPair.publicKey);
        const privateKeyEncrypted = await this.encryptJSON(
            JSON.parse(keyPair.privateKey),
            password,
            `zk-wallet:${walletId}`
        );
        const kycCredential = await this.buildKYCCredential(kycPayload, password, walletId);

        const user = {
            id: userId,
            username: `zk_${zkId}`,
            username_normalized: `zk_${zkIdNormalized}`,
            email: null,
            password_hash: null,
            auth_method: 'zero_knowledge',
            zk_id: zkId,
            zk_id_normalized: zkIdNormalized,
            created_at: new Date().toISOString(),
            last_login: null,
            is_active: true
        };

        const zkWallet = {
            id: walletId,
            user_id: userId,
            zk_id: zkId,
            zk_id_normalized: zkIdNormalized,
            public_key: keyPair.publicKey,
            public_key_fingerprint: publicFingerprint,
            private_key_encrypted: privateKeyEncrypted,
            proof_type: 'ECDSA challenge-response + encrypted KYC commitment',
            kyc: kycCredential,
            created_at: new Date().toISOString(),
            is_active: true
        };

        this.users.push(user);
        this.zkWallets.push(zkWallet);
        await this.saveAuthData();

        return {
            user: this.publicUser(user),
            zkWallet: this.publicZKWallet(zkWallet)
        };
    }

    async attachKYCEncryptedEvidence(walletId, password, evidenceItems = []) {
        await this.ensureReady();

        const wallet = this.zkWallets.find(candidate => candidate.id === walletId);
        if (!wallet) throw new Error('Wallet ZK introuvable pour les pieces KYC');
        if (!Array.isArray(evidenceItems) || evidenceItems.length === 0) {
            return this.publicZKWallet(wallet);
        }

        const storedEvidence = [];
        for (const item of evidenceItems) {
            if (!item?.file || !item?.manifest) continue;
            storedEvidence.push(await this.storeKYCEncryptedEvidence(walletId, password, item));
        }

        wallet.kyc = wallet.kyc || {};
        wallet.kyc.evidence_manifests = storedEvidence;
        wallet.kyc.evidence_status = storedEvidence.length ? 'encrypted_local' : 'missing';
        wallet.kyc.public_claims = {
            ...(wallet.kyc.public_claims || {}),
            evidence_count: storedEvidence.length,
            identity_document_present: storedEvidence.some(item => item.type === 'identity_document'),
            address_proof_present: storedEvidence.some(item => item.type === 'address_proof'),
            liveness_video_present: storedEvidence.some(item => item.type === 'face_video'),
            voice_sample_present: storedEvidence.some(item => item.type === 'voice_sample')
        };

        await this.saveAuthData();
        return this.publicZKWallet(wallet);
    }

    async prepareKYCFileEvidence(type, file) {
        await this.ensureReady();

        if (!(file instanceof Blob)) {
            throw new Error('Piece KYC invalide');
        }
        if (file.size <= 0) {
            throw new Error('Piece KYC vide');
        }
        if (file.size > KYC_MAX_EVIDENCE_BYTES) {
            throw new Error('Piece trop lourde: limite 30 Mo pour cette demo locale');
        }

        const buffer = await file.arrayBuffer();
        const sha256 = await this.sha256Hex(new Uint8Array(buffer));
        const manifest = {
            id: this.randomId(`evidence_${type}`),
            type,
            name: file.name || `${type}.${this.extensionFromMime(file.type)}`,
            mime: file.type || 'application/octet-stream',
            size: file.size,
            sha256,
            captured_at: new Date().toISOString(),
            storage: 'pending_encryption'
        };

        return { manifest, file };
    }

    async storeKYCEncryptedEvidence(walletId, password, item) {
        const buffer = await item.file.arrayBuffer();
        const aad = `kyc-evidence:${walletId}:${item.manifest.id}`;
        const encrypted = await this.encryptBytes(new Uint8Array(buffer), password, aad);
        const storedRecord = {
            id: item.manifest.id,
            wallet_id: walletId,
            type: item.manifest.type,
            manifest: {
                ...item.manifest,
                storage: 'indexeddb_encrypted'
            },
            encrypted,
            stored_at: new Date().toISOString()
        };

        await this.putEvidenceRecord(storedRecord);
        return storedRecord.manifest;
    }

    async loginZK(zkIdentifier, password) {
        await this.ensureReady();

        const zkIdNormalized = this.normalizeZkIdentifier(zkIdentifier);
        const user = this.users.find(candidate =>
            candidate.auth_method === 'zero_knowledge' &&
            candidate.is_active !== false &&
            candidate.zk_id_normalized === zkIdNormalized
        );

        if (!user) {
            throw new Error('Wallet ZK introuvable');
        }

        const wallet = this.zkWallets.find(candidate =>
            candidate.user_id === user.id &&
            candidate.is_active !== false
        );

        if (!wallet?.private_key_encrypted || !wallet?.public_key) {
            throw new Error('Wallet ZK invalide ou ancien format');
        }

        let privateKeyJwk;
        try {
            privateKeyJwk = await this.decryptJSON(
                wallet.private_key_encrypted,
                password,
                `zk-wallet:${wallet.id}`
            );
        } catch (error) {
            throw new Error('Authentification ZK echouee');
        }

        const proofValid = await this.verifyZKChallenge(privateKeyJwk, JSON.parse(wallet.public_key), wallet.id);
        if (!proofValid) {
            throw new Error('Preuve ZK invalide');
        }

        const kycProof = await this.verifyKYCCredential(wallet, password);

        user.last_login = new Date().toISOString();
        const session = this.createSession(user.id, 'zero_knowledge');
        await this.saveAuthData();

        return {
            user: this.publicUser(user),
            zkWallet: this.publicZKWallet(wallet),
            kycProof,
            session
        };
    }

    async verifyZKChallenge(privateKeyJwk, publicKeyJwk, walletId) {
        const privateKey = await crypto.subtle.importKey(
            'jwk',
            privateKeyJwk,
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['sign']
        );
        const publicKey = await crypto.subtle.importKey(
            'jwk',
            publicKeyJwk,
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['verify']
        );
        const challenge = this.encode(`zk-login:${walletId}:${Date.now()}:${this.randomBase64Url(24)}`);
        const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, challenge);

        return crypto.subtle.verify(
            { name: 'ECDSA', hash: 'SHA-256' },
            publicKey,
            signature,
            challenge
        );
    }

    async generateZKKeyPair() {
        const keyPair = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['sign', 'verify']
        );

        const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
        const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);

        return {
            publicKey: JSON.stringify(publicKeyJwk),
            privateKey: JSON.stringify(privateKeyJwk)
        };
    }

    async buildKYCCredential(input, password, walletId, userId = null) {
        const record = this.normalizeKYCInput(input);
        if (!record) {
            return { status: 'missing', public_claims: {}, commitment: null, encrypted_vault: null, verified_at: null };
        }

        this.validateKYCRecord(record);

        const age = this.calculateAge(record.birth_date);
        if (age < 18) {
            throw new Error('Le KYC LibraDemosChain exige une personne majeure (18+)');
        }

        const policy = this.getKYCPolicy(record.country);
        const evidence = this.normalizeEvidenceManifests(input.evidence || input.evidence_manifests || []);
        const assuranceLevel = this.determineAssuranceLevel(record, evidence);
        const privateSalt = this.randomBase64Url(32);
        const canonicalRecord = this.canonicalize(record);
        const commitment = await this.sha256Hex(`${canonicalRecord}.${privateSalt}`);
        const zkProof = await this.generateZKProof(record, privateSalt, commitment, policy);
        const vc = await this.buildVerifiableCredential(walletId, userId, record, assuranceLevel, policy, commitment);

        const vault = {
            schema_version: 2,
            record,
            evidence,
            private_salt: privateSalt,
            commitment,
            zk_proof: zkProof,
            policy: { country: record.country, ...policy },
            assurance_level: assuranceLevel,
            created_at: new Date().toISOString()
        };
        const encryptedVault = await this.encryptJSON(vault, password, `kyc:${walletId}`);

        return {
            status: 'self_attested',
            commitment,
            assurance_level: assuranceLevel,
            verifiable_credential: vc,
            public_claims: vc.credentialSubject,
            evidence_manifests: evidence,
            evidence_status: evidence.length ? 'pending_encrypted_storage' : 'missing',
            encrypted_vault: encryptedVault,
            verified_at: new Date().toISOString(),
            expiry: vc.expirationDate
        };
    }

    async verifyKYCCredential(wallet, password) {
        const credential = wallet.kyc;
        if (!credential?.encrypted_vault || !credential?.commitment) {
            return {
                valid: false,
                status: credential?.status || 'missing',
                public_claims: credential?.public_claims || {},
                assurance_level: 'basic'
            };
        }

        if (this.isCredentialExpired(credential.verifiable_credential)) {
            return {
                valid: false,
                status: 'expired',
                public_claims: credential.public_claims || {},
                assurance_level: credential.assurance_level || 'basic',
                expiry: credential.verifiable_credential?.expirationDate
            };
        }

        try {
            const vault = await this.decryptJSON(credential.encrypted_vault, password, `kyc:${wallet.id}`);
            const expected = await this.sha256Hex(`${this.canonicalize(vault.record)}.${vault.private_salt}`);
            const commitmentValid = this.constantTimeEqual(expected, credential.commitment);
            const zkProofValid = await this.verifyZKProof(vault.zk_proof, credential.commitment);
            const valid = commitmentValid && zkProofValid;

            return {
                valid,
                status: valid ? credential.status : 'invalid',
                commitment: credential.commitment,
                assurance_level: credential.assurance_level || vault.assurance_level || 'basic',
                public_claims: credential.public_claims,
                verifiable_credential: credential.verifiable_credential,
                evidence_manifests: credential.evidence_manifests || [],
                verified_at: credential.verified_at,
                expiry: credential.expiry
            };
        } catch (error) {
            return {
                valid: false,
                status: 'locked',
                public_claims: credential.public_claims || {},
                assurance_level: credential.assurance_level || 'basic'
            };
        }
    }

    normalizeKYCInput(input = {}) {
        const legalName = this.normalizeDisplay(input.legalName || input.legal_name || '');
        const birthDate = this.normalizeDisplay(input.birthDate || input.birth_date || '');
        const country = this.normalizeDisplay(input.country || '').toUpperCase();
        const documentType = this.normalizeDisplay(input.documentType || input.document_type || '');
        const documentReference = this.normalizeDisplay(input.documentReference || input.document_reference || '');
        const addressLine = this.normalizeDisplay(input.addressLine || input.address_line || '');
        const postalCode = this.normalizeDisplay(input.postalCode || input.postal_code || '');
        const city = this.normalizeDisplay(input.city || '');
        const addressProofType = this.normalizeDisplay(input.addressProofType || input.address_proof_type || '');
        const consent = Boolean(input.consent);

        const hasAnyValue = [legalName, birthDate, country, documentType, documentReference, addressLine, postalCode, city, addressProofType].some(Boolean);
        if (!hasAnyValue) return null;

        return {
            legal_name: legalName,
            birth_date: birthDate,
            country,
            address_line: addressLine,
            postal_code: postalCode,
            city,
            address_proof_type: addressProofType,
            document_type: documentType,
            document_reference: documentReference,
            consent
        };
    }

    validateKYCRecord(record) {
        if (!record.consent) {
            throw new Error('Consentement KYC requis pour chiffrer le coffre local');
        }
        if (record.legal_name.length < 2) {
            throw new Error('Nom legal requis pour le KYC');
        }
        if (!/^\d{4}-\d{2}-\d{2}$/.test(record.birth_date) || Number.isNaN(Date.parse(record.birth_date))) {
            throw new Error('Date de naissance KYC invalide');
        }
        if (!/^[A-Z]{2,5}$/.test(record.country)) {
            throw new Error('Pays KYC invalide');
        }
        if (record.address_line.length < 6 || record.city.length < 2 || record.postal_code.length < 2) {
            throw new Error('Adresse KYC incomplete');
        }
        if (!record.address_proof_type) {
            throw new Error('Type de justificatif de domicile requis');
        }
        if (!record.document_type) {
            throw new Error('Type de document KYC requis');
        }
        if (record.document_reference.length < 4) {
            throw new Error('Reference document: minimum 4 caracteres');
        }
    }

    normalizeEvidenceManifests(evidence = []) {
        const allowedTypes = new Set(['identity_document', 'address_proof', 'face_video', 'voice_sample']);
        return evidence
            .filter(item => item && allowedTypes.has(item.type) && item.sha256)
            .map(item => ({
                id: item.id,
                type: item.type,
                name: this.normalizeDisplay(item.name || item.type),
                mime: this.normalizeDisplay(item.mime || 'application/octet-stream'),
                size: Number(item.size) || 0,
                sha256: item.sha256,
                captured_at: item.captured_at || new Date().toISOString(),
                storage: item.storage || 'pending_encryption'
            }));
    }

    calculateAge(birthDate) {
        const today = new Date();
        const birth = new Date(`${birthDate}T00:00:00`);
        let age = today.getFullYear() - birth.getFullYear();
        const monthDiff = today.getMonth() - birth.getMonth();

        if (monthDiff < 0 || (monthDiff === 0 && today.getDate() < birth.getDate())) {
            age -= 1;
        }

        if (age < 0 || age > 130) {
            throw new Error('Date de naissance KYC incoherente');
        }

        return age;
    }

    countryGroup(country) {
        const eu = new Set([
            'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE',
            'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT',
            'RO', 'SK', 'SI', 'ES', 'SE'
        ]);
        if (eu.has(country)) return 'EU';
        if (['CH', 'NO', 'IS', 'LI'].includes(country)) return 'EEA_CH';
        return 'OTHER';
    }

    async hashPassword(password, salt = null, iterations = this.config.iterations) {
        const saltBytes = salt ? this.base64UrlToBytes(salt) : this.randomBytes(this.config.salt_size_bytes);
        const key = await this.importPasswordKey(password);
        const bits = await crypto.subtle.deriveBits(
            { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
            key,
            this.config.key_size_bits
        );
        const hash = this.bytesToBase64Url(new Uint8Array(bits));
        const saltOut = this.bytesToBase64Url(saltBytes);

        return `pbkdf2_sha256$${iterations}$${saltOut}$${hash}`;
    }

    async verifyPassword(password, storedHash) {
        if (!storedHash) return false;

        if (storedHash.startsWith('pbkdf2_sha256$')) {
            const [, iterationsRaw, salt, expected] = storedHash.split('$');
            const iterations = Number(iterationsRaw);
            if (!iterations || !salt || !expected) return false;

            const actual = await this.hashPassword(password, salt, iterations);
            return this.constantTimeEqual(actual, storedHash);
        }

        if (/^[a-f0-9]+:[a-f0-9]+$/i.test(storedHash)) {
            return this.verifyLegacyPBKDF2Hash(password, storedHash);
        }

        return false;
    }

    async verifyLegacyPBKDF2Hash(password, storedHash) {
        const [expectedHash, saltHex] = storedHash.split(':');
        const salt = new Uint8Array(saltHex.match(/.{1,2}/g).map(hex => parseInt(hex, 16)));
        const key = await this.importPasswordKey(password);
        const iterationsToTry = Array.from(new Set([this.legacyIterations, 100000, 600000]));

        for (const iterations of iterationsToTry) {
            const bits = await crypto.subtle.deriveBits(
                { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
                key,
                256
            );
            const actual = Array.from(new Uint8Array(bits))
                .map(byte => byte.toString(16).padStart(2, '0'))
                .join('');
            if (this.constantTimeEqual(actual, expectedHash)) return true;
        }

        return false;
    }

    async encryptJSON(payload, password, aad = '') {
        const salt = this.randomBytes(this.config.salt_size_bytes);
        const iv = this.randomBytes(12);
        const key = await this.deriveAesKey(password, salt, this.config.iterations);
        const plaintext = this.encode(JSON.stringify(payload));
        const cipher = await crypto.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: this.encode(aad)
            },
            key,
            plaintext
        );

        return JSON.stringify({
            v: 1,
            alg: 'AES-256-GCM',
            kdf: 'PBKDF2-HMAC-SHA256',
            iterations: this.config.iterations,
            salt: this.bytesToBase64Url(salt),
            iv: this.bytesToBase64Url(iv),
            aad: await this.sha256Hex(aad),
            ct: this.bytesToBase64Url(new Uint8Array(cipher))
        });
    }

    async decryptJSON(encryptedPayload, password, aad = '') {
        const payload = JSON.parse(encryptedPayload);
        const salt = this.base64UrlToBytes(payload.salt);
        const iv = this.base64UrlToBytes(payload.iv);
        const ct = this.base64UrlToBytes(payload.ct);
        const key = await this.deriveAesKey(password, salt, Number(payload.iterations) || this.config.iterations);
        const clear = await crypto.subtle.decrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: this.encode(aad)
            },
            key,
            ct
        );

        return JSON.parse(this.decode(clear));
    }

    async deriveAesKey(password, salt, iterations) {
        const key = await this.importPasswordKey(password);
        return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
            key,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    async importPasswordKey(password) {
        return crypto.subtle.importKey(
            'raw',
            this.encode(password),
            { name: 'PBKDF2' },
            false,
            ['deriveBits', 'deriveKey']
        );
    }

    createSession(userId, authMethod) {
        const now = Date.now();
        const token = `ldc_${this.randomBase64Url(32)}`;
        const store = this.getSessionStore();
        const previousToken = store?.getItem(LDC_AUTH_TOKEN_KEY);
        const session = {
            id: token,
            user_id: userId,
            auth_method: authMethod,
            created_at: new Date(now).toISOString(),
            expires_at: new Date(now + this.config.session_duration_minutes * 60 * 1000).toISOString()
        };

        this.sessions = this.sessions.filter(existing =>
            existing.id !== previousToken &&
            existing.user_id !== userId &&
            new Date(existing.expires_at).getTime() > now
        );
        this.sessions.push(session);

        if (store) store.setItem(LDC_AUTH_TOKEN_KEY, token);

        return session;
    }

    getCurrentUser() {
        const store = this.getSessionStore();
        const token = store?.getItem(LDC_AUTH_TOKEN_KEY);
        if (!token) return null;

        const session = this.sessions.find(candidate => candidate.id === token);
        if (!session || new Date(session.expires_at).getTime() <= Date.now()) {
            this.logout();
            return null;
        }

        const user = this.users.find(candidate => candidate.id === session.user_id && candidate.is_active !== false);
        return user ? this.publicUser(user) : null;
    }

    getCurrentSession() {
        const store = this.getSessionStore();
        const token = store?.getItem(LDC_AUTH_TOKEN_KEY);
        if (!token) return null;
        return this.sessions.find(candidate => candidate.id === token) || null;
    }

    logout() {
        const store = this.getSessionStore();
        const token = store?.getItem(LDC_AUTH_TOKEN_KEY);
        if (token) {
            this.sessions = this.sessions.filter(session => session.id !== token);
            store.removeItem(LDC_AUTH_TOKEN_KEY);
            this.saveAuthData();
        }
    }

    pruneExpiredSessions() {
        const now = Date.now();
        this.sessions = this.sessions.filter(session =>
            session?.expires_at && new Date(session.expires_at).getTime() > now
        );
    }

    publicUser(user) {
        if (!user) return null;
        return {
            id: user.id,
            username: user.username,
            email: user.email,
            auth_method: user.auth_method,
            zk_id: user.zk_id,
            created_at: user.created_at,
            last_login: user.last_login,
            is_active: user.is_active !== false
        };
    }

    publicZKWallet(wallet) {
        if (!wallet) return null;
        return {
            id: wallet.id,
            user_id: wallet.user_id,
            zk_id: wallet.zk_id,
            public_key_fingerprint: wallet.public_key_fingerprint,
            proof_type: wallet.proof_type,
            kyc_status: wallet.kyc?.status || 'missing',
            kyc_commitment: wallet.kyc?.commitment || null,
            kyc_assurance_level: wallet.kyc?.assurance_level || 'basic',
            kyc_expiry: wallet.kyc?.expiry || null,
            kyc_public_claims: wallet.kyc?.public_claims || {},
            kyc_vc_type: wallet.kyc?.verifiable_credential?.type || null,
            created_at: wallet.created_at,
            is_active: wallet.is_active !== false
        };
    }

    assertPasswordPolicy(password) {
        const score = this.evaluatePasswordStrength(password);
        if (score.score < 4) {
            throw new Error('Mot de passe trop faible: 10 caracteres min. avec majuscule, minuscule et chiffre');
        }
    }

    evaluatePasswordStrength(password = '') {
        const checks = {
            length: password.length >= 10,
            lower: /[a-z]/.test(password),
            upper: /[A-Z]/.test(password),
            number: /\d/.test(password),
            symbol: /[^A-Za-z0-9]/.test(password)
        };
        const score = Object.values(checks).filter(Boolean).length;
        const label = ['Tres faible', 'Faible', 'Moyen', 'Bon', 'Fort', 'Tres fort'][score] || 'Tres faible';

        return { score, label, checks };
    }

    validateEmail(email) {
        return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    }

    normalizeDisplay(value = '') {
        return String(value).trim().replace(/\s+/g, ' ');
    }

    normalizeLoose(value = '') {
        return String(value).trim().toLowerCase();
    }

    normalizeEmail(value = '') {
        return this.normalizeLoose(value);
    }

    normalizeZkIdentifier(value = '') {
        const clean = this.normalizeLoose(value);
        if (!/^[a-z0-9_.-]{8,64}$/.test(clean)) return '';
        return clean;
    }

    async sha256Hex(value) {
        const bytes = typeof value === 'string' ? this.encode(value) : value;
        const digest = await crypto.subtle.digest('SHA-256', bytes);
        return Array.from(new Uint8Array(digest))
            .map(byte => byte.toString(16).padStart(2, '0'))
            .join('');
    }

    constantTimeEqual(left, right) {
        const a = String(left);
        const b = String(right);
        const max = Math.max(a.length, b.length);
        let diff = a.length ^ b.length;

        for (let index = 0; index < max; index += 1) {
            diff |= (a.charCodeAt(index) || 0) ^ (b.charCodeAt(index) || 0);
        }

        return diff === 0;
    }

    canonicalize(value) {
        if (Array.isArray(value)) {
            return `[${value.map(item => this.canonicalize(item)).join(',')}]`;
        }
        if (value && typeof value === 'object') {
            return `{${Object.keys(value).sort().map(key =>
                `${JSON.stringify(key)}:${this.canonicalize(value[key])}`
            ).join(',')}}`;
        }
        return JSON.stringify(value);
    }

    randomId(prefix) {
        return `${prefix}_${Date.now()}_${this.randomBase64Url(12)}`;
    }

    randomBase64Url(size) {
        return this.bytesToBase64Url(this.randomBytes(size));
    }

    randomBytes(size) {
        const bytes = new Uint8Array(size);
        crypto.getRandomValues(bytes);
        return bytes;
    }

    encode(value) {
        return new TextEncoder().encode(value);
    }

    decode(value) {
        return new TextDecoder().decode(value);
    }

    bytesToBase64Url(bytes) {
        let binary = '';
        bytes.forEach(byte => {
            binary += String.fromCharCode(byte);
        });
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    base64UrlToBytes(value) {
        const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
        const padded = normalized.padEnd(normalized.length + ((4 - normalized.length % 4) % 4), '=');
        return Uint8Array.from(atob(padded), char => char.charCodeAt(0));
    }

    getKYCPolicy(country) {
        return KYC_POLICIES[country] || KYC_POLICIES['OTHER'];
    }

    determineAssuranceLevel(record, evidenceManifests = []) {
        const evidenceTypes = new Set((evidenceManifests || []).map(e => e.type));
        const hasDocument = evidenceTypes.has('identity_document');
        const hasAddress = evidenceTypes.has('address_proof') ||
            Boolean(record?.address_line && record?.address_proof_type);
        const hasLiveness = evidenceTypes.has('face_video');
        const hasVoice = evidenceTypes.has('voice_sample');

        if (hasDocument && hasAddress && hasLiveness && hasVoice) return 'enhanced';
        if (hasDocument && hasAddress && hasLiveness) return 'enhanced';
        if (hasDocument && hasAddress) return 'standard';
        if (record?.document_type && record?.document_reference && record?.address_line) return 'standard';
        return 'basic';
    }

    async buildVerifiableCredential(walletId, userId, record, assuranceLevel, policy, commitment) {
        const now = new Date();
        const expiryDate = new Date(now.getTime() + (policy.credential_validity_days || 365) * 86400000);
        const nullifiers = {
            vote_generic:       await this.computeNullifier(walletId, 'vote:generic_demo_v1'),
            membership_generic: await this.computeNullifier(walletId, 'membership:ldemo_dao_v1'),
            reward_generic:     await this.computeNullifier(walletId, 'reward:demo_campaign_v1')
        };
        return {
            '@context': ['https://www.w3.org/2018/credentials/v1', 'https://ldemo.io/credentials/kyc/v1'],
            type: ['VerifiableCredential', 'LibraDemosKYCCredential'],
            issuer: 'did:ldemo:self_attested_demo_v1',
            issuanceDate: now.toISOString(),
            expirationDate: expiryDate.toISOString(),
            credentialSubject: {
                id: `did:ldemo:wallet:${walletId}`,
                verified_human: true,
                country_policy: record.country,
                country_group: policy.country_group,
                assurance_level: assuranceLevel,
                civic_access: ASSURANCE_LEVELS[assuranceLevel]?.civic_access || 'none',
                age_over_18: true,
                document_attested: Boolean(record.document_type),
                address_attested: Boolean(record.address_line && record.address_proof_type),
                liveness_attested: false,
                voice_attested: false,
                disclosed_fields: ['age_over_18', 'country_group', 'document_attested', 'address_attested', 'assurance_level']
            },
            proof: {
                type: 'EcdsaP256Challenge_SHA256_AES256GCM_LocalDemo',
                commitment,
                nullifiers,
                assurance_level: assuranceLevel,
                created: now.toISOString(),
                status: 'self_attested_demo'
            }
        };
    }

    async computeNullifier(walletId, context) {
        return this.sha256Hex(`nullifier:${context}:${walletId}`);
    }

    async generateZKProof(record, privateSalt, commitment, policy) {
        const age = this.calculateAge(record.birth_date);
        const witnessHash    = await this.sha256Hex(`zkwitness:${this.canonicalize(record)}:${privateSalt}`);
        const rangeProofAge  = await this.sha256Hex(`range_proof:age_over_${policy.min_age}:${age >= policy.min_age}:${privateSalt}`);
        const policyProof    = await this.sha256Hex(`policy_proof:${record.country}:${policy.min_age}:${privateSalt}`);
        const addressProof   = await this.sha256Hex(`address_proof:${Boolean(record.address_line)}:${privateSalt}`);
        return {
            proof_system: 'sha256_pedersen_simulation_v1',
            note: 'Demo – pas un vrai zk-SNARK. Production: Groth16 / PLONK circuit requis.',
            commitment,
            witness_hash: witnessHash,
            public_inputs: {
                range_proof_age_over_18: rangeProofAge,
                policy_satisfied: policyProof,
                address_proof: addressProof,
                country_policy: record.country
            },
            created_at: new Date().toISOString()
        };
    }

    async verifyZKProof(proof, commitment) {
        if (!proof?.commitment || !commitment) return false;
        return this.constantTimeEqual(proof.commitment, commitment);
    }

    isCredentialExpired(vc) {
        if (!vc?.expirationDate) return false;
        return new Date(vc.expirationDate).getTime() <= Date.now();
    }

    async generateSelectiveDisclosure(wallet, password, disclosedFields = []) {
        if (!wallet?.kyc?.encrypted_vault) {
            throw new Error('Coffre KYC introuvable');
        }
        const vault = await this.decryptJSON(wallet.kyc.encrypted_vault, password, `kyc:${wallet.id}`);
        const values = {};
        for (const field of disclosedFields) {
            if (vault.record && field in vault.record) values[field] = vault.record[field];
        }
        return {
            wallet_id: wallet.id,
            disclosed_fields: disclosedFields,
            values,
            verifiable_credential: wallet.kyc.verifiable_credential,
            generated_at: new Date().toISOString()
        };
    }

    extensionFromMime(mime) {
        const map = {
            'image/jpeg': 'jpg',
            'image/png': 'png',
            'image/gif': 'gif',
            'image/webp': 'webp',
            'application/pdf': 'pdf',
            'video/mp4': 'mp4',
            'video/webm': 'webm',
            'audio/webm': 'weba',
            'audio/mpeg': 'mp3',
            'audio/ogg': 'ogg',
            'audio/wav': 'wav'
        };
        return map[mime] || 'bin';
    }

    async encryptBytes(bytes, password, aad = '') {
        const salt = this.randomBytes(this.config.salt_size_bytes);
        const iv = this.randomBytes(12);
        const key = await this.deriveAesKey(password, salt, this.config.iterations);
        const cipher = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: this.encode(aad) },
            key,
            bytes
        );
        return JSON.stringify({
            v: 1,
            alg: 'AES-256-GCM',
            kdf: 'PBKDF2-HMAC-SHA256',
            iterations: this.config.iterations,
            salt: this.bytesToBase64Url(salt),
            iv: this.bytesToBase64Url(iv),
            aad: await this.sha256Hex(aad),
            ct: this.bytesToBase64Url(new Uint8Array(cipher))
        });
    }

    async decryptBytes(encryptedPayload, password, aad = '') {
        const payload = JSON.parse(encryptedPayload);
        const salt = this.base64UrlToBytes(payload.salt);
        const iv = this.base64UrlToBytes(payload.iv);
        const ct = this.base64UrlToBytes(payload.ct);
        const key = await this.deriveAesKey(password, salt, Number(payload.iterations) || this.config.iterations);
        const clear = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv, additionalData: this.encode(aad) },
            key,
            ct
        );
        return new Uint8Array(clear);
    }

    openEvidenceDB() {
        return new Promise((resolve, reject) => {
            if (!globalThis.indexedDB) {
                reject(new Error('IndexedDB indisponible dans ce navigateur'));
                return;
            }
            const request = indexedDB.open(KYC_EVIDENCE_DB, 1);
            request.onupgradeneeded = event => {
                const db = event.target.result;
                if (!db.objectStoreNames.contains(KYC_EVIDENCE_STORE)) {
                    db.createObjectStore(KYC_EVIDENCE_STORE, { keyPath: 'id' });
                }
            };
            request.onsuccess = event => resolve(event.target.result);
            request.onerror = event => reject(event.target.error);
        });
    }

    async putEvidenceRecord(record) {
        const db = await this.openEvidenceDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(KYC_EVIDENCE_STORE, 'readwrite');
            const store = tx.objectStore(KYC_EVIDENCE_STORE);
            const request = store.put(record);
            request.onsuccess = () => { db.close(); resolve(); };
            request.onerror = event => { db.close(); reject(event.target.error); };
        });
    }

    async getEvidenceRecord(id) {
        const db = await this.openEvidenceDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(KYC_EVIDENCE_STORE, 'readonly');
            const store = tx.objectStore(KYC_EVIDENCE_STORE);
            const request = store.get(id);
            request.onsuccess = event => { db.close(); resolve(event.target.result || null); };
            request.onerror = event => { db.close(); reject(event.target.error); };
        });
    }

    async deleteEvidenceRecord(id) {
        const db = await this.openEvidenceDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(KYC_EVIDENCE_STORE, 'readwrite');
            const store = tx.objectStore(KYC_EVIDENCE_STORE);
            const request = store.delete(id);
            request.onsuccess = () => { db.close(); resolve(); };
            request.onerror = event => { db.close(); reject(event.target.error); };
        });
    }
}

const authManager = new AuthenticationManager();
globalThis.authManager = authManager;
