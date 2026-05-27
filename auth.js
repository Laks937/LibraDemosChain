/**
 * Gestion d'authentification avec deux méthodes:
 * 1. Classique: Username, Email, Password
 * 2. Zero Knowledge: Authentification sans révéler le mot de passe
 */

/**
 * Gestion d'authentification avec deux méthodes:
 * 1. Classique: Username, Email, Password
 * 2. Zero Knowledge: Authentification sans révéler le mot de passe (démo front-end)
 */

class AuthenticationManager {
    constructor() {
        this.users = [];
        this.zkWallets = [];
        this.sessions = [];
        this.config = { iterations: 100000, salt_size_bytes: 16 };
        this.loadAuthData();
    }

    async loadAuthData() {
        try {
            const stored = localStorage.getItem('auth_data');
            if (stored) {
                const data = JSON.parse(stored);
                this.users = data.users || [];
                this.zkWallets = data.zk_wallets || [];
                this.sessions = data.sessions || [];
                this.config = data.config || this.config;
                return;
            }
            const response = await fetch('auth.json');
            const data = await response.json();
            this.users = data.users || [];
            this.zkWallets = data.zk_wallets || [];
            this.sessions = data.sessions || [];
            this.config = data.config || this.config;
        } catch (error) {
            console.error('Erreur lors du chargement des données d\'authentification:', error);
            this.users = this.users || [];
            this.zkWallets = this.zkWallets || [];
            this.sessions = this.sessions || [];
        }
    }

    async hashPassword(password, salt = null) {
        const encoder = new TextEncoder();
        // générer un salt hex si absent
        if (!salt) {
            const saltBytes = crypto.getRandomValues(new Uint8Array(16));
            salt = Array.from(saltBytes).map(b => b.toString(16).padStart(2, '0')).join('');
        }
        const saltBytes = new Uint8Array(salt.match(/.{1,2}/g).map(h => parseInt(h, 16)));

        const pwKey = await crypto.subtle.importKey(
            'raw',
            encoder.encode(password), { name: 'PBKDF2' },
            false, ['deriveBits', 'deriveKey']
        );

        const iterations = (this.config && this.config.iterations) ? this.config.iterations : 100000;
        const derivedBits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
            pwKey,
            256
        );

        const hashArray = Array.from(new Uint8Array(derivedBits));
        const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
        return `${hashHex}:${salt}`;
    }

    async verifyPassword(password, passwordHash) {
        if (!passwordHash) return false;
        const parts = passwordHash.split(':');
        if (parts.length !== 2) return false;
        const [, salt] = parts;
        const newHash = await this.hashPassword(password, salt);
        return newHash === passwordHash;
    }

    async registerClassic(username, email, password, confirmPassword) {
        // Validations
        if (!username || username.length < 3) {
            throw new Error('Le nom d\'utilisateur doit contenir au moins 3 caractères');
        }
        if (!email || !this.validateEmail(email)) {
            throw new Error('Email invalide');
        }
        if (password !== confirmPassword) {
            throw new Error('Les mots de passe ne correspondent pas');
        }
        if (password.length < 8) {
            throw new Error('Le mot de passe doit contenir au moins 8 caractères');
        }

        // Vérifier que l'utilisateur n'existe pas
        if (this.users.some(u => u.username === username || u.email === email)) {
            throw new Error('Cet utilisateur existe déjà');
        }

        const passwordHash = await this.hashPassword(password);
        const user = {
            id: `user_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
            username,
            email,
            password_hash: passwordHash,
            auth_method: 'classic',
            created_at: new Date().toISOString(),
            last_login: null,
            is_active: true
        };

        this.users.push(user);
        await this.saveAuthData();
        return user;
    }

    async loginClassic(usernameOrEmail, password) {
        const user = this.users.find(u =>
            (u.username === usernameOrEmail || u.email === usernameOrEmail) &&
            u.auth_method === 'classic'
        );

        if (!user) {
            throw new Error('Identifiants invalides');
        }

        const isValid = await this.verifyPassword(password, user.password_hash);
        if (!isValid) {
            throw new Error('Identifiants invalides');
        }

        // Créer une session
        const session = this.createSession(user.id);
        user.last_login = new Date().toISOString();
        await this.saveAuthData();

        return { user, session };
    }

    createSession(userId) {
        const token = this.generateToken();
        const session = {
            id: token,
            user_id: userId,
            created_at: new Date().toISOString(),
            expires_at: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString()
        };
        this.sessions.push(session);
        localStorage.setItem('auth_token', token);
        this.saveAuthData(); // persist sessions
        return session;
    }

    generateToken() {
        const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
        const payload = btoa(JSON.stringify({
            iat: Math.floor(Date.now() / 1000),
            exp: Math.floor(Date.now() / 1000) + 7 * 24 * 60 * 60
        }));
        const signature = Array.from(crypto.getRandomValues(new Uint8Array(32)))
            .map(b => b.toString(16).padStart(2, '0')).join('');
        return `${header}.${payload}.${signature}`;
    }

    async registerZK(zkIdentifier, password) {
        if (!zkIdentifier || zkIdentifier.length < 8) {
            throw new Error('L\'identifiant ZK doit contenir au moins 8 caractères');
        }
        if (!password || password.length < 8) {
            throw new Error('Le mot de passe doit contenir au moins 8 caractères');
        }

        // Générer clés publique/privée
        const { publicKey, privateKey } = await this.generateZKKeyPair();
        const zkProof = await this.generateZKProof(password, publicKey);

        const user = {
            id: `zk_user_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
            username: `zk_${zkIdentifier}`,
            email: null,
            password_hash: await this.hashPassword(password),
            auth_method: 'zero_knowledge',
            created_at: new Date().toISOString(),
            last_login: null,
            is_active: true
        };

        const zkWallet = {
            id: `zk_wallet_${Date.now()}`,
            user_id: user.id,
            public_key: publicKey,
            private_key_encrypted: await this.encryptPrivateKey(privateKey, password),
            zero_knowledge_proof: zkProof,
            created_at: new Date().toISOString(),
            is_active: true
        };

        this.users.push(user);
        this.zkWallets.push(zkWallet);
        await this.saveAuthData();

        return { user, zkWallet };
    }

    async loginZK(zkIdentifier, password) {
        const user = this.users.find(u =>
            u.auth_method === 'zero_knowledge' &&
            u.username === `zk_${zkIdentifier}`
        );

        if (!user) {
            throw new Error('Wallet ZK introuvable');
        }

        const zkWallet = this.zkWallets.find(w => w.user_id === user.id);
        if (!zkWallet) {
            throw new Error('Wallet ZK invalide');
        }

        // Déchiffrer la clé privée localement avec le password (le password n'est pas envoyé)
        let privateKeyJwkStr;
        try {
            privateKeyJwkStr = await this.decryptPrivateKey(zkWallet.private_key_encrypted, password);
        } catch (e) {
            throw new Error('Authentification ZK échouée (clé privée incorrecte)');
        }

        try {
            const privateKeyJwk = JSON.parse(privateKeyJwkStr);
            const publicKeyJwk = JSON.parse(zkWallet.public_key);

            // Importer les clés et signer un challenge
            const privateKey = await crypto.subtle.importKey('jwk', privateKeyJwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
            const publicKey = await crypto.subtle.importKey('jwk', publicKeyJwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);

            const challenge = crypto.getRandomValues(new Uint8Array(32));
            const signature = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, privateKey, challenge);
            const verified = await crypto.subtle.verify({ name: 'RSASSA-PKCS1-v1_5' }, publicKey, signature, challenge);

            if (!verified) throw new Error('Preuve ZK invalide');
        } catch (e) {
            throw new Error('Authentification ZK échouée (vérification de la preuve)');
        }

        const session = this.createSession(user.id);
        user.last_login = new Date().toISOString();
        await this.saveAuthData();

        return { user, zkWallet, session };
    }

    async generateZKKeyPair() {
        const keyPair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
            true, ['sign', 'verify']
        );

        const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
        const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);

        return {
            publicKey: JSON.stringify(publicKeyJwk),
            privateKey: JSON.stringify(privateKeyJwk)
        };
    }

    async generateZKProof(password, publicKey) {
        // Pour la démo front-end, on crée un hash combinant password et publicKey.
        const encoder = new TextEncoder();
        const data = encoder.encode(password + publicKey);
        const hashBuffer = await crypto.subtle.digest('SHA-256', data);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    }

    async encryptPrivateKey(privateKey, password) {
        const encoder = new TextEncoder();
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));

        const pwKey = await crypto.subtle.importKey(
            'raw',
            encoder.encode(password), { name: 'PBKDF2' },
            false, ['deriveKey']
        );

        const iterations = (this.config && this.config.iterations) ? this.config.iterations : 100000;
        const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
            pwKey, { name: 'AES-GCM', length: 256 },
            true, ['encrypt', 'decrypt']
        );

        const cipherBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv },
            key,
            encoder.encode(privateKey)
        );

        const toB64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
        return JSON.stringify({ ct: toB64(cipherBuffer), iv: Array.from(iv), salt: Array.from(salt) });
    }

    async decryptPrivateKey(encryptedKey, password) {
        const obj = JSON.parse(encryptedKey);
        const ct = Uint8Array.from(atob(obj.ct), c => c.charCodeAt(0));
        const iv = new Uint8Array(obj.iv);
        const salt = new Uint8Array(obj.salt);

        const encoder = new TextEncoder();
        const pwKey = await crypto.subtle.importKey(
            'raw',
            encoder.encode(password), { name: 'PBKDF2' },
            false, ['deriveKey']
        );

        const iterations = (this.config && this.config.iterations) ? this.config.iterations : 100000;
        const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
            pwKey, { name: 'AES-GCM', length: 256 },
            true, ['encrypt', 'decrypt']
        );

        const plainBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct.buffer);
        return new TextDecoder().decode(plainBuffer);
    }

    validateEmail(email) {
        const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        return re.test(email);
    }

    getCurrentUser() {
        const token = localStorage.getItem('auth_token');
        if (!token) return null;

        const session = this.sessions.find(s => s.id === token);
        if (!session) return null;

        return this.users.find(u => u.id === session.user_id);
    }

    logout() {
        const token = localStorage.getItem('auth_token');
        if (token) {
            this.sessions = this.sessions.filter(s => s.id !== token);
            localStorage.removeItem('auth_token');
            this.saveAuthData();
        }
    }

    async saveAuthData() {
        const data = {
            users: this.users,
            zk_wallets: this.zkWallets,
            sessions: this.sessions,
            config: this.config || { password_algorithm: 'PBKDF2-SHA256', iterations: 100000, hash_length: 64, zk_algorithm: 'RSA-2048' }
        };
        try {
            localStorage.setItem('auth_data', JSON.stringify(data));
            console.log('Données d\'authentification sauvegardées dans localStorage.');
        } catch (e) {
            console.error('Erreur lors de la sauvegarde des données d\'authentification:', e);
        }
    }
}

// Initialiser le gestionnaire
const authManager = new AuthenticationManager();