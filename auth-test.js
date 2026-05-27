/**
 * Script de démonstration et test du système d'authentification
 * Ouvrir dans la console du navigateur (F12) sur auth.html
 */

console.log(`
╔══════════════════════════════════════════════════════════════╗
║   LibraDemosChain - Système d'Authentification v1.0          ║
║   🔐 Demo Script & Testing                                   ║
╚══════════════════════════════════════════════════════════════╝
`);

// Fonction helper pour les logs
function logSection(title) {
    console.log(`\n${'═'.repeat(60)}`);
    console.log(`📌 ${title}`);
    console.log('═'.repeat(60));
}

function logSuccess(message) {
    console.log(`✅ ${message}`);
}

function logError(message) {
    console.error(`❌ ${message}`);
}

function logInfo(message) {
    console.log(`ℹ️  ${message}`);
}

// ============================================================
// TEST 1: INSCRIPTION CLASSIQUE
// ============================================================
async function testClassicRegister() {
    logSection('TEST 1: Inscription Classique');

    try {
        const user = await authManager.registerClassic(
            'test_user_' + Date.now(),
            'test_' + Date.now() + '@example.com',
            'TestPassword123',
            'TestPassword123'
        );

        logSuccess(`Utilisateur créé: ${user.username}`);
        logInfo(`ID: ${user.id}`);
        logInfo(`Email: ${user.email}`);
        logInfo(`Password Hash: ${user.password_hash.substring(0, 32)}...`);
        logInfo(`Auth Method: ${user.auth_method}`);

        return user;
    } catch (error) {
        logError(error.message);
        return null;
    }
}

// ============================================================
// TEST 2: CONNEXION CLASSIQUE
// ============================================================
async function testClassicLogin(username, password) {
    logSection('TEST 2: Connexion Classique');

    try {
        const result = await authManager.loginClassic(username, password);

        logSuccess(`Connecté en tant que: ${result.user.username}`);
        logInfo(`User ID: ${result.user.id}`);
        logInfo(`Session Token: ${result.session.id.substring(0, 40)}...`);
        logInfo(`Session Expiration: ${result.session.expires_at}`);

        return result;
    } catch (error) {
        logError(error.message);
        return null;
    }
}

// ============================================================
// TEST 3: VALIDATION DES CHAMPS
// ============================================================
async function testValidation() {
    logSection('TEST 3: Validation des Champs');

    const testCases = [{
            name: 'Username trop court',
            fn: () => authManager.registerClassic('ab', 'test@test.com', 'pass1234', 'pass1234'),
            shouldFail: true
        },
        {
            name: 'Email invalide',
            fn: () => authManager.registerClassic('testuser', 'invalidemail', 'pass1234', 'pass1234'),
            shouldFail: true
        },
        {
            name: 'Password trop court',
            fn: () => authManager.registerClassic('testuser', 'test@test.com', 'short', 'short'),
            shouldFail: true
        },
        {
            name: 'Passwords non-correspondants',
            fn: () => authManager.registerClassic('testuser', 'test@test.com', 'pass1234', 'different'),
            shouldFail: true
        }
    ];

    for (const test of testCases) {
        try {
            await test.fn();
            if (test.shouldFail) {
                logError(`${test.name}: Devrait échouer mais a réussi`);
            } else {
                logSuccess(test.name);
            }
        } catch (error) {
            if (test.shouldFail) {
                logSuccess(`${test.name}: ${error.message}`);
            } else {
                logError(`${test.name}: ${error.message}`);
            }
        }
    }
}

// ============================================================
// TEST 4: SÉCURITÉ - CHIFFREMENT DES PASSWORDS
// ============================================================
async function testPasswordEncryption() {
    logSection('TEST 4: Sécurité - Chiffrement des Passwords');

    const password = 'MySecurePassword123';

    // Générer 2 hashs du même password - ils doivent être différents (salts différents)
    const hash1 = await authManager.hashPassword(password);
    const hash2 = await authManager.hashPassword(password);

    logInfo(`Hash 1: ${hash1.substring(0, 40)}...`);
    logInfo(`Hash 2: ${hash2.substring(0, 40)}...`);

    if (hash1 !== hash2) {
        logSuccess('Chaque hash utilise un salt différent ✓');
    } else {
        logError('Les salts ne sont pas différents');
    }

    // Vérifier que la même combinaison password+salt donne le même hash
    const [hashValue, salt] = hash1.split(':');
    const hash1_verify = await authManager.hashPassword(password, salt);

    if (hash1 === hash1_verify) {
        logSuccess('Vérification de password correcte ✓');
    } else {
        logError('Vérification de password échouée');
    }

    // Vérifier que un mauvais password est rejeté
    const wrongPassword = 'WrongPassword';
    const hash_wrong = await authManager.hashPassword(wrongPassword, salt);

    if (hash1 !== hash_wrong) {
        logSuccess('Mauvais password est rejeté ✓');
    } else {
        logError('Mauvais password a été accepté');
    }
}

// ============================================================
// TEST 5: ZERO KNOWLEDGE - INSCRIPTION
// ============================================================
async function testZKRegister() {
    logSection('TEST 5: Inscription Zero Knowledge');

    try {
        const zkId = 'zk_demo_' + Date.now();
        const zkPassword = 'ZKPassword123';

        const result = await authManager.registerZK(zkId, zkPassword);

        logSuccess(`Wallet ZK créé: ${zkId}`);
        logInfo(`User ID: ${result.user.id}`);
        logInfo(`Public Key (JWK): ${result.zkWallet.public_key.substring(0, 50)}...`);
        logInfo(`ZK Proof: ${result.zkWallet.zero_knowledge_proof.substring(0, 40)}...`);
        logInfo(`Private Key (chiffré): ${result.zkWallet.private_key_encrypted.substring(0, 40)}...`);

        return result;
    } catch (error) {
        logError(error.message);
        return null;
    }
}

// ============================================================
// TEST 6: ZERO KNOWLEDGE - CONNEXION
// ============================================================
async function testZKLogin(zkId, zkPassword) {
    logSection('TEST 6: Connexion Zero Knowledge');

    try {
        const result = await authManager.loginZK(zkId, zkPassword);

        logSuccess(`Connecté au wallet ZK: ${zkId}`);
        logInfo(`User ID: ${result.user.id}`);
        logInfo(`Session Token: ${result.session.id.substring(0, 40)}...`);
        logInfo(`ZK Proof Verified: ${result.zkWallet.zero_knowledge_proof.substring(0, 40)}...`);

        return result;
    } catch (error) {
        logError(error.message);
        return null;
    }
}

// ============================================================
// TEST 7: SESSIONS
// ============================================================
function testSessions() {
    logSection('TEST 7: Gestion des Sessions');

    const currentUser = authManager.getCurrentUser();
    const token = localStorage.getItem('auth_token');

    if (currentUser) {
        logSuccess(`Utilisateur connecté: ${currentUser.username}`);
        logInfo(`User ID: ${currentUser.id}`);
        logInfo(`Token: ${token.substring(0, 40)}...`);
    } else {
        logInfo('Aucun utilisateur connecté');
    }

    logInfo(`Sessions actives: ${authManager.sessions.length}`);
}

// ============================================================
// TEST 8: ÉTAT GLOBAL
// ============================================================
function testGlobalState() {
    logSection('TEST 8: État Global du Système');

    logInfo(`Total users: ${authManager.users.length}`);
    logInfo(`Total ZK wallets: ${authManager.zkWallets.length}`);
    logInfo(`Active sessions: ${authManager.sessions.length}`);

    console.log('\n📊 Utilisateurs:');
    authManager.users.forEach(user => {
        console.log(`   - ${user.username} (${user.auth_method}) - ${user.created_at}`);
    });

    if (authManager.zkWallets.length > 0) {
        console.log('\n🔐 Wallets ZK:');
        authManager.zkWallets.forEach(wallet => {
            console.log(`   - ${wallet.id} - ${wallet.created_at}`);
        });
    }
}

// ============================================================
// RUNNER - Exécuter tous les tests
// ============================================================
async function runAllTests() {
    logSection('EXÉCUTION DE TOUS LES TESTS');

    let testUserClassic;
    let testUserZK;

    // Test 1: Inscription classique
    testUserClassic = await testClassicRegister();

    // Test 2: Connexion classique
    if (testUserClassic) {
        await testClassicLogin(testUserClassic.username, 'TestPassword123');
    }

    // Test 3: Validation
    await testValidation();

    // Test 4: Encryption
    await testPasswordEncryption();

    // Test 5: ZK Register
    testUserZK = await testZKRegister();

    // Test 6: ZK Login
    if (testUserZK) {
        const zkId = testUserZK.user.username.replace('zk_', '');
        await testZKLogin(zkId, 'ZKPassword123');
    }

    // Test 7: Sessions
    testSessions();

    // Test 8: État global
    testGlobalState();

    logSection('✅ TOUS LES TESTS TERMINÉS');
}

// ============================================================
// EXPORT DES TESTS
// ============================================================
console.log(`
🧪 Tests disponibles:
   • testClassicRegister()     - Créer un utilisateur classique
   • testClassicLogin(u, p)    - Connexion classique
   • testValidation()          - Tester les validations
   • testPasswordEncryption()  - Tester le chiffrement
   • testZKRegister()          - Créer un wallet ZK
   • testZKLogin(id, p)        - Connexion ZK
   • testSessions()            - Vérifier les sessions
   • testGlobalState()         - État global
   • runAllTests()             - Exécuter tous les tests

📝 Exemple d'utilisation:
   await runAllTests()
   
   ou
   
   const user = await testClassicRegister()
   await testClassicLogin(user.username, 'TestPassword123')
`);

// Auto-run si démarrage depuis console
if (typeof window !== 'undefined' && window.location.pathname.includes('auth')) {
    // Ne pas exécuter automatiquement, laisser l'utilisateur choisir
    console.log('\n💡 Tapez runAllTests() pour exécuter les tests');
}