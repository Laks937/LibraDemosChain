/**
 * LibraDemosChain auth smoke tests.
 * Open auth.html, then run: await runAllTests()
 */

function logSection(title) {
    console.log(`\n${'='.repeat(68)}\n${title}\n${'='.repeat(68)}`);
}

function logOk(message) {
    console.log(`[OK] ${message}`);
}

function logFail(message) {
    console.error(`[FAIL] ${message}`);
}

function logInfo(message) {
    console.log(`[INFO] ${message}`);
}

async function waitForAuth() {
    if (typeof authManager === 'undefined') {
        throw new Error('authManager introuvable. Ouvrez auth.html avant de lancer les tests.');
    }
    await authManager.ready;
}

async function testClassicRegister() {
    logSection('TEST 1 - Inscription classique');
    await waitForAuth();

    const stamp = Date.now();
    const user = await authManager.registerClassic(
        `test_user_${stamp}`,
        `test_${stamp}@example.com`,
        'StrongPass123!',
        'StrongPass123!'
    );

    logOk(`Utilisateur cree: ${user.username}`);
    logInfo(`Methode: ${user.auth_method}`);
    return user;
}

async function testClassicLogin(username) {
    logSection('TEST 2 - Connexion classique');
    const result = await authManager.loginClassic(username, 'StrongPass123!');

    logOk(`Connecte: ${result.user.username}`);
    logInfo(`Session expire: ${result.session.expires_at}`);
    return result;
}

async function testValidation() {
    logSection('TEST 3 - Validations');

    const cases = [
        {
            name: 'Username trop court',
            fn: () => authManager.registerClassic('ab', 'valid@example.com', 'StrongPass123!', 'StrongPass123!')
        },
        {
            name: 'Email invalide',
            fn: () => authManager.registerClassic('valid_user', 'invalidemail', 'StrongPass123!', 'StrongPass123!')
        },
        {
            name: 'Password faible',
            fn: () => authManager.registerClassic('valid_user2', 'valid2@example.com', 'password', 'password')
        },
        {
            name: 'Confirmation differente',
            fn: () => authManager.registerClassic('valid_user3', 'valid3@example.com', 'StrongPass123!', 'OtherPass123!')
        }
    ];

    for (const testCase of cases) {
        try {
            await testCase.fn();
            logFail(`${testCase.name}: aurait du echouer`);
        } catch (error) {
            logOk(`${testCase.name}: ${error.message}`);
        }
    }
}

async function testPasswordEncryption() {
    logSection('TEST 4 - Hash password PBKDF2');

    const password = 'MySecurePassword123!';
    const hash1 = await authManager.hashPassword(password);
    const hash2 = await authManager.hashPassword(password);

    if (hash1 !== hash2) logOk('Deux hashs du meme mot de passe sont differents grace au salt');
    else logFail('Les salts ne varient pas');

    if (await authManager.verifyPassword(password, hash1)) logOk('Verification du bon mot de passe');
    else logFail('Le bon mot de passe est rejete');

    if (!(await authManager.verifyPassword('WrongPassword123!', hash1))) logOk('Mauvais mot de passe rejete');
    else logFail('Mauvais mot de passe accepte');
}

async function testZKRegister() {
    logSection('TEST 5 - Creation ZK KYC');

    const stamp = Date.now();
    const zkId = `zk_demo_${stamp}`;
    const result = await authManager.registerZK(zkId, 'ZkStrongPass123!', {
        legalName: 'Alice Demo',
        birthDate: '1990-01-15',
        country: 'FR',
        documentType: 'id_card',
        documentReference: `DOC-${stamp}`,
        consent: true
    });

    const storedWallet = authManager.zkWallets.find(wallet => wallet.id === result.zkWallet.id);
    const vaultText = storedWallet.kyc.encrypted_vault;

    logOk(`Wallet cree: ${result.zkWallet.zk_id}`);
    logInfo(`Empreinte publique: ${result.zkWallet.public_key_fingerprint.slice(0, 24)}...`);
    logInfo(`Commitment KYC: ${result.zkWallet.kyc_commitment.slice(0, 24)}...`);

    if (!vaultText.includes('Alice Demo') && !vaultText.includes('DOC-')) {
        logOk('Les champs KYC ne sont pas stockes en clair');
    } else {
        logFail('Le coffre KYC contient du clair');
    }

    return { zkId, result };
}

async function testZKLogin(zkId) {
    logSection('TEST 6 - Connexion ZK et preuve KYC');

    const result = await authManager.loginZK(zkId, 'ZkStrongPass123!');

    if (result.kycProof.valid) logOk('Commitment KYC verifie apres dechiffrement local');
    else logFail(`KYC non valide: ${result.kycProof.status}`);

    logInfo(`Claims publics: ${JSON.stringify(result.kycProof.public_claims)}`);
    return result;
}

function testSessions() {
    logSection('TEST 7 - Sessions');

    const currentUser = authManager.getCurrentUser();
    const session = authManager.getCurrentSession();

    if (currentUser && session) {
        logOk(`Session active pour ${currentUser.username}`);
        logInfo(`Expiration: ${session.expires_at}`);
    } else {
        logFail('Aucune session active');
    }
}

function testGlobalState() {
    logSection('TEST 8 - Etat global');
    logInfo(`Users: ${authManager.users.length}`);
    logInfo(`ZK wallets: ${authManager.zkWallets.length}`);
    logInfo(`Sessions: ${authManager.sessions.length}`);
}

async function runAllTests() {
    logSection('LANCEMENT DES TESTS AUTH');
    await waitForAuth();

    const classicUser = await testClassicRegister();
    await testClassicLogin(classicUser.username);
    await testValidation();
    await testPasswordEncryption();

    const zk = await testZKRegister();
    await testZKLogin(zk.zkId);

    testSessions();
    testGlobalState();
    logSection('TESTS TERMINES');
}

Object.assign(globalThis, {
    testClassicRegister,
    testClassicLogin,
    testValidation,
    testPasswordEncryption,
    testZKRegister,
    testZKLogin,
    testSessions,
    testGlobalState,
    runAllTests
});

console.log('Tests auth disponibles: await runAllTests()');
