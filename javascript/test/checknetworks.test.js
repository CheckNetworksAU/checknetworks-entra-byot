'use strict';

// The Check Networks adapter: its request to POST /otp, and each of the API's
// answers (tests/fixtures/checknetworks.json) mapped to Entra's response, on
// the adapter alone and through the shared SendOtp handler.

const { test, beforeEach, afterEach, mock } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const Module = require('node:module');
const { CompactEncrypt } = require('jose');
const { SecretClient } = require('@azure/keyvault-secrets');
const fixtures = require('../../tests/fixtures/checknetworks.json');
const profile = require('../../setup/providers/checknetworks.json');
const catalog = require('../../setup/providers/catalog.json');
const providers = require('../src/functions/providers');
const jwe = require('../src/functions/jwe');
const { OtpDelivery } = require('../src/functions/delivery');
const { OUTCOME } = require('../src/functions/providerResult');
const { isValidProviderUrl, parseProviderTimeout } = require('../src/functions/providerTransport');
const { CredentialTokenService, credentialTokenService } = require('../src/functions/credentials');

const checknetworks = providers.selectProvider('checknetworks');
const SECRET_NAME = 'checknetworks-api-token';

const delivery = new OtpDelivery({
    phoneNumber: '+61412345678',
    message: 'Use verification code 012345 for Microsoft authentication.',
    otp: '012345',
    channel: 'sms',
    messageId: 'message-id',
    correlationId: 'correlation-id',
    locale: 'en-AU',
    riskContext: { scenario: 'signIn', ipAddress: '203.0.113.10', other: 'PRIVATE-RISK' },
    nonce: 'nonce-1',
    tenantId: '11111111-2222-3333-4444-555555555555',
    ttlSeconds: 300,
});
const input = {
    channel: 'sms',
    endpoint: fixtures.endpoint,
    delivery,
    credential: { mode: 'apiKey', secret: 'token-secret', identity: '' },
    env: {},
};
const response = (json, providerHttpStatus = 200, validJson = true) => ({
    json,
    providerHttpStatus,
    ok: providerHttpStatus >= 200 && providerHttpStatus < 300,
    validJson,
    elapsedMs: 1,
});
const recorded = (answer) => (Object.hasOwn(answer, 'rawBody')
    ? response(null, answer.httpStatus, false)
    : response(answer.body, answer.httpStatus));
const bodyOf = (request) => JSON.parse(request.body);

test('Check Networks is selected by name, in API-key mode, with one Key Vault secret', () => {
    for (const name of ['checknetworks', ' CheckNetworks ', 'CHECKNETWORKS']) {
        assert.equal(providers.selectProvider(name), checknetworks);
    }
    assert.equal(providers.checknetworks, checknetworks);
    assert.equal(checknetworks.name, 'checknetworks');
    assert.equal(checknetworks.authenticationMode, 'apiKey');
    assert.deepEqual(checknetworks.credentialSpec, { mode: 'apiKey', keyVaultSecretName: SECRET_NAME });
    assert.ok(Object.isFrozen(checknetworks));
    assert.ok(Object.isFrozen(checknetworks.credentialSpec));
});

test('the profile matches the adapter, and the catalog lists it once', () => {
    const { deployment } = profile;
    assert.equal(deployment.enabled, true);
    assert.equal(deployment.providerName.toLowerCase(), checknetworks.name);
    assert.deepEqual(deployment.languages, ['javascript']);
    assert.deepEqual(deployment.supportedEndpointRegions, ['global', 'eu']);
    assert.deepEqual(deployment.authentication, {
        mode: checknetworks.authenticationMode,
        keyVaultSecretName: checknetworks.credentialSpec.keyVaultSecretName,
    });
    for (const field of ['tenantId', 'AccessTokenScopeTenant', 'environmentVariables']) {
        assert.equal(Object.hasOwn(deployment, field), false, field);
    }
    // Both routes reach the same endpoint: setup picks one by the customer's tenant.
    assert.deepEqual(Object.keys(deployment.routes), ['global', 'eu']);
    for (const region of ['global', 'eu']) {
        const route = deployment.routes[region];
        assert.deepEqual(route, {
            smsEndpoint: fixtures.endpoint,
            voiceEndpoint: fixtures.endpoint,
            timeoutMilliseconds: 1500,
            retryIntervalSeconds: 30,
        }, region);
        assert.ok(isValidProviderUrl(route.smsEndpoint));
        assert.equal(parseProviderTimeout(String(route.timeoutMilliseconds)), 1500);
    }

    const entries = catalog.providers.filter((entry) => entry.id === 'checknetworks');
    assert.deepEqual(entries, [{ id: 'checknetworks', displayName: 'Check Networks', file: 'checknetworks.json' }]);
});

test('both channels send the request to POST /otp with the token, the message as Entra wrote it', () => {
    for (const channel of ['sms', 'voice']) {
        const request = checknetworks.createRequest({ ...input, channel });
        assert.equal(request.url, fixtures.endpoint);
        assert.equal(request.method, 'POST');
        assert.deepEqual(request.headers, {
            Authorization: ['Bearer', 'token-secret'].join(' '),
            'Content-Type': 'application/json',
            Accept: 'application/json',
        });
        assert.deepEqual(bodyOf(request), {
            channel,
            phoneNumber: '+61412345678',
            message: delivery.message,
            nonce: 'nonce-1',
            correlationId: 'correlation-id',
            otp: '012345',
            locale: 'en-AU',
            tenantId: '11111111-2222-3333-4444-555555555555',
            ttlSeconds: 300,
            riskContext: { scenario: 'signIn', ipAddress: '203.0.113.10' },
        });
        assert.doesNotMatch(request.body, /PRIVATE-RISK/);
    }
});

test('the code is sent exactly as Entra sent it, leading zeros and all', () => {
    for (const otp of ['012345', '000000', '0012345678', 'a.b']) {
        for (const channel of ['sms', 'voice']) {
            const body = bodyOf(checknetworks.createRequest({
                ...input, channel, delivery: new OtpDelivery({ ...delivery, otp }),
            }));
            assert.equal(body.otp, otp);
            assert.equal(body.message, delivery.message);
        }
    }
    for (const otp of [undefined, null, '']) {
        const body = bodyOf(checknetworks.createRequest({
            ...input, delivery: new OtpDelivery({ ...delivery, otp }),
        }));
        assert.equal(Object.hasOwn(body, 'otp'), false, JSON.stringify(otp));
    }
});

test('optional fields that are absent or malformed are left out, never invented', () => {
    const bare = new OtpDelivery({
        phoneNumber: delivery.phoneNumber,
        message: delivery.message,
        channel: 'sms',
        messageId: 'message-id',
        correlationId: '',
        nonce: 'nonce-1',
    });
    assert.deepEqual(bodyOf(checknetworks.createRequest({ ...input, delivery: bare })), {
        channel: 'sms',
        phoneNumber: delivery.phoneNumber,
        message: delivery.message,
        nonce: 'nonce-1',
        correlationId: 'message-id',
    });
    for (const ttlSeconds of [0, -1, 1.5, '300', null]) {
        const body = bodyOf(checknetworks.createRequest({
            ...input, delivery: new OtpDelivery({ ...delivery, ttlSeconds }),
        }));
        assert.equal(Object.hasOwn(body, 'ttlSeconds'), false, JSON.stringify(ttlSeconds));
    }
    for (const tenantId of [123, '', '   ', null]) {
        const body = bodyOf(checknetworks.createRequest({
            ...input, delivery: new OtpDelivery({ ...delivery, tenantId }),
        }));
        assert.equal(Object.hasOwn(body, 'tenantId'), false, JSON.stringify(tenantId));
    }
    for (const [riskContext, expected] of [
        [null, undefined],
        [{ scenario: null, ipAddress: null }, undefined],
        [{ scenario: 'signIn' }, { scenario: 'signIn' }],
        [{ ipAddress: '2001:db8::1', other: 'PRIVATE-RISK' }, { ipAddress: '2001:db8::1' }],
    ]) {
        const body = bodyOf(checknetworks.createRequest({
            ...input, delivery: new OtpDelivery({ ...delivery, riskContext }),
        }));
        assert.deepEqual(body.riskContext, expected);
    }
});

test('no request is built without a nonce, a token, a recipient or a supported channel', () => {
    for (const nonce of [undefined, null, '', '   ', 42]) {
        assert.throws(() => checknetworks.createRequest({
            ...input, delivery: new OtpDelivery({ ...delivery, nonce }),
        }), /nonce is required/);
    }
    for (const credential of [undefined, null, {}, { mode: 'apiKey', secret: '' }, { mode: 'apiKey', secret: '  ' }]) {
        assert.throws(() => checknetworks.createRequest({ ...input, credential }), /missing token/);
    }
    for (const channel of ['fax', '', undefined, 1]) {
        assert.throws(() => checknetworks.createRequest({ ...input, channel }), /unsupported channel/);
    }
    for (const fields of [{ phoneNumber: '' }, { message: ' ' }, { phoneNumber: null }]) {
        assert.throws(() => checknetworks.createRequest({
            ...input, delivery: new OtpDelivery({ ...delivery, ...fields }),
        }), /incomplete delivery/);
    }
});

for (const answer of fixtures.answers) {
    test(`POST /otp answering ${answer.httpStatus} (${answer.name}) maps to Entra's ${answer.endpointStatus}`, () => {
        const result = checknetworks.interpretResponse(recorded(answer));
        assert.equal(result.outcome, OUTCOME[answer.outcome.toUpperCase()]);
        assert.equal(result.httpStatus, answer.endpointStatus);
        assert.equal(result.providerHttpStatus, answer.httpStatus);
        assert.equal(result.statusRecognized, true);
        assert.equal(result.failureReason, answer.failureReason ?? null);
        if (answer.providerMessageId) assert.equal(result.providerMessageId, answer.providerMessageId);
        if (answer.providerStatusName) assert.equal(result.providerStatusName, answer.providerStatusName);
    });
}

for (const answer of fixtures.unrecognized) {
    test(`${answer.name} fails closed as a provider failure`, () => {
        const result = checknetworks.interpretResponse(recorded(answer));
        assert.equal(result.outcome, OUTCOME.FAIL);
        assert.equal(result.httpStatus, answer.endpointStatus);
        assert.equal(result.failureReason, answer.failureReason);
        assert.equal(result.providerMessageId, null);
    });
}

test('only a short code from our error reaches the logs', () => {
    for (const code of ['PRIVATE free text +61412345678', 123, '', 'x'.repeat(65), null]) {
        const blocked = checknetworks.interpretResponse(response({ error: { code } }, 422));
        assert.deepEqual([blocked.outcome, blocked.httpStatus, blocked.providerStatusName],
            [OUTCOME.BLOCK, 422, 'refused']);
        const failed = checknetworks.interpretResponse(response({ error: { code } }, 400));
        assert.equal(failed.providerStatusName, null);
    }
    const blocked = checknetworks.interpretResponse(response(null, 422, false));
    assert.deepEqual([blocked.outcome, blocked.httpStatus, blocked.failureReason],
        [OUTCOME.BLOCK, 422, 'provider_blocked']);
});

// Through the shared handler, as the Function runs it.

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
let handler;
const originalLoad = Module._load;
const registration = mock.method(Module, '_load', function (name, ...args) {
    if (name === './providers') {
        return { selectProvider: (...args) => providers.selectProvider(...args) };
    }
    if (name === './jwe') {
        return { decryptDeliveryContext: (...args) => jwe.decryptDeliveryContext(...args) };
    }
    if (name === '@azure/functions') {
        return {
            app: {
                hook: { appStart: () => {}, appTerminate: () => {} },
                http: (_name, options) => { handler = options.handler; },
            },
        };
    }
    return originalLoad.call(this, name, ...args);
});
try {
    require('../src/functions/SendOtp');
} finally {
    registration.mock.restore();
}

const envKeys = [
    'EPP_ENCRYPTION_KEY_ID', 'AZURE_CLIENT_ID', 'EPP_PROVIDER_NAME', 'EPP_PROVIDER_TIMEOUT_MS',
    'EPP_PROVIDER_SMS_ENDPOINT', 'EPP_PROVIDER_VOICE_ENDPOINT', 'EPP_PROVIDER_AUTH_MODE',
    'EPP_PROVIDER_TENANT_ID', 'EPP_PROVIDER_SCOPE', 'EPP_OUTBOUND_CLIENT_ID',
    'EPP_OUTBOUND_MI_CLIENT_ID', 'KEY_VAULT_URL', 'EPP_DECRYPTION_KEY_PEM',
];
const context = {
    nonce: 'PRIVATE-NONCE',
    phoneNumber: '+61412345678',
    message: 'Use verification code 048213 for Microsoft authentication.',
    otp: '048213',
    locale: 'en-AU',
    riskContext: { scenario: 'signIn', ipAddress: '203.0.113.10' },
};
const TENANT = '11111111-2222-3333-4444-555555555555';
let savedEnv;
let service;
let fetchMock;
let getSecret;
let records;

const answering = (httpStatus, text) => async () => ({
    ok: httpStatus >= 200 && httpStatus < 300,
    status: httpStatus,
    text: async () => text,
});
const answerText = (answer) => (Object.hasOwn(answer, 'rawBody') ? answer.rawBody : JSON.stringify(answer.body));

beforeEach(() => {
    savedEnv = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
    for (const key of envKeys) delete process.env[key];
    Object.assign(process.env, {
        EPP_DECRYPTION_KEY_PEM: privateKey.export({ type: 'pkcs8', format: 'pem' }),
        KEY_VAULT_URL: 'https://unit-test.vault.azure.net',
        EPP_PROVIDER_NAME: 'checknetworks',
        EPP_PROVIDER_AUTH_MODE: 'apiKey',
        EPP_PROVIDER_SMS_ENDPOINT: profile.deployment.routes.global.smsEndpoint,
        EPP_PROVIDER_VOICE_ENDPOINT: profile.deployment.routes.global.voiceEndpoint,
        EPP_PROVIDER_TIMEOUT_MS: String(profile.deployment.routes.global.timeoutMilliseconds),
    });
    service = new CredentialTokenService();
    mock.method(credentialTokenService, 'getCredentials', (...args) => service.getCredentials(...args));
    mock.method(credentialTokenService, 'close', () => service.close());
    getSecret = mock.method(SecretClient.prototype, 'getSecret', async () => ({ value: 'PRIVATE-API-TOKEN' }));
    const accepted = fixtures.answers.find((answer) => answer.name === 'accepted');
    fetchMock = mock.method(global, 'fetch', answering(200, JSON.stringify(accepted.body)));
});

afterEach(() => {
    service.close();
    mock.restoreAll();
    for (const [key, value] of Object.entries(savedEnv)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
    }
});

async function envelope(overrides = {}, deliveryContext = context) {
    const encryptedDeliveryContext = await new CompactEncrypt(Buffer.from(JSON.stringify(deliveryContext)))
        .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM', kid: 'PRIVATE-KID' })
        .encrypt(publicKey);
    return {
        type: 'microsoft.mfa.otpDeliver.v1',
        channel: 1,
        mode: 1,
        tenantId: TENANT,
        ttlSeconds: 300,
        correlationId: 'correlation-id',
        encryptedDeliveryContext,
        ...overrides,
    };
}

async function invoke(body) {
    records = [];
    const capture = (value) => records.push(JSON.parse(value));
    const result = await handler({
        headers: { get: () => null },
        text: async () => JSON.stringify(body),
    }, {
        invocationId: 'function-invocation-id',
        log: capture,
        warn: capture,
        error: capture,
    });
    assert.equal(records.at(-1).eventName, 'request_completed');
    assert.equal(records.at(-1).httpStatus, result.status);
    // No token, nonce, number or code in the Function's logs.
    assert.doesNotMatch(JSON.stringify(records), /PRIVATE|61412345678|048213/);
    return result;
}

function failure(result, status, error) {
    assert.equal(result.status, status);
    assert.equal(result.jsonBody.error, error);
    assert.equal(result.jsonBody.nonce, undefined);
}

test('Function: evaluation never reads the token or calls Check Networks', async () => {
    const result = await invoke(await envelope({ mode: 2 }));
    assert.equal(result.status, 200);
    assert.deepEqual(result.jsonBody, {
        nonce: context.nonce, correlationId: 'correlation-id', providerStatus: 'accepted',
    });
    assert.deepEqual([getSecret.mock.callCount(), fetchMock.mock.callCount()], [0, 0]);
});

test('Function: a live code reaches POST /otp with its nonce, tenant and TTL, and is accepted', async () => {
    for (const [channel, name] of [[1, 'sms'], [2, 'voice'], ['voice', 'voice']]) {
        const result = await invoke(await envelope({ channel }));
        assert.equal(result.status, 200);
        assert.deepEqual(result.jsonBody, {
            nonce: context.nonce, correlationId: 'correlation-id', providerStatus: 'accepted',
        });
        const [url, request] = fetchMock.mock.calls.at(-1).arguments;
        assert.equal(url, fixtures.endpoint);
        assert.equal(request.method, 'POST');
        assert.equal(request.redirect, 'manual');
        assert.equal(request.headers.Authorization, 'Bearer PRIVATE-API-TOKEN');
        assert.deepEqual(JSON.parse(request.body), {
            channel: name,
            phoneNumber: context.phoneNumber,
            message: context.message,
            nonce: context.nonce,
            correlationId: 'correlation-id',
            otp: context.otp,
            locale: context.locale,
            tenantId: TENANT,
            ttlSeconds: 300,
            riskContext: context.riskContext,
        });
    }
    assert.equal(fetchMock.mock.callCount(), 3);
    assert.equal(getSecret.mock.callCount(), 3);
    assert.ok(getSecret.mock.calls.every((call) => call.arguments[0] === SECRET_NAME));
});

test('Function: a request without tenantId or ttlSeconds still sends, without them', async () => {
    const body = await envelope();
    delete body.tenantId;
    delete body.ttlSeconds;
    assert.equal((await invoke(body)).status, 200);
    const sent = JSON.parse(fetchMock.mock.calls.at(-1).arguments[1].body);
    assert.equal(Object.hasOwn(sent, 'tenantId'), false);
    assert.equal(Object.hasOwn(sent, 'ttlSeconds'), false);
    assert.equal(sent.nonce, context.nonce);
});

for (const answer of [...fixtures.answers, ...fixtures.unrecognized]) {
    test(`Function: POST /otp answering ${answer.httpStatus} (${answer.name}) answers Entra ${answer.endpointStatus}`, async () => {
        fetchMock.mock.mockImplementation(answering(answer.httpStatus, answerText(answer)));
        const result = await invoke(await envelope());
        if (answer.endpointStatus === 200) {
            assert.equal(result.status, 200);
            assert.equal(result.jsonBody.providerStatus, 'accepted');
        } else {
            failure(result, answer.endpointStatus, answer.error ?? 'provider_delivery_failed');
        }
        assert.equal(fetchMock.mock.callCount(), 1);
    });
}

test('Function: Check Networks not answering within the timeout is a 504', async () => {
    process.env.EPP_PROVIDER_TIMEOUT_MS = '5';
    fetchMock.mock.mockImplementation(async (_url, { signal }) => new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(new Error('PRIVATE-ABORT')), { once: true });
    }));
    failure(await invoke(await envelope()), 504, 'provider_delivery_failed');
});

test('Function: a token missing from Key Vault stops before Check Networks is called', async () => {
    for (const secret of [{ value: '' }, { value: 'PRIVATE-API-TOKEN', properties: { enabled: false } }]) {
        getSecret.mock.mockImplementation(async () => secret);
        failure(await invoke(await envelope()), 502, 'provider_delivery_failed');
    }
    assert.equal(fetchMock.mock.callCount(), 0);
});
