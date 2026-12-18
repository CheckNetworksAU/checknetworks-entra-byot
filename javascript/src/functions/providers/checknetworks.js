'use strict';

// Check Networks: Microsoft Entra ID sign-in codes by SMS and by voice call,
// through the Check Networks API's POST /otp. Both channels go to the same
// endpoint with the request's channel; Check Networks places the voice call
// and reads the code out itself, so the message is sent as Entra wrote it.
//
// The Function authenticates with one long-lived token, issued for the
// customer's Entra MFA integration in the Check Networks portal and kept in
// the Key Vault secret named below (API-key mode). The token sends codes for
// that integration alone.
//
// Check Networks answers in Entra's terms, so the mapping is by HTTP status:
//   200 {"result": {"status": "accepted", "id": ...}}  accepted (not delivered)
//   400  bad request, or a tenantId that is not the integration's
//   401, 403  the token is revoked, expired or lacks otp:send (the Function answers 400)
//   422  refused by the integration's policy: paused, destination_not_allowed,
//        cap_reached, sender_blocked (the Function answers 422 provider_blocked)
//   429  too many codes to the number or from the integration
//   502  the send failed
//   504  the send did not finish within its time budget: check before a retry,
//        because the code may have gone
// Anything else, or a 200 that does not say accepted, is a failure (502).

const { OUTCOME, ProviderResult, classifyFailure, endpointHttpStatus } = require('../providerResult');

const KEY_VAULT_SECRET_NAME = 'checknetworks-api-token';
const CHANNELS = new Set(['sms', 'voice']);
// The statuses Check Networks documents for POST /otp; any other is unrecognized.
const DOCUMENTED = new Set([200, 400, 401, 403, 422, 429, 502, 504]);
// Our error codes are short snake_case words, so only those are kept for the logs.
const CODE = /^[a-z][a-z0-9_]{0,63}$/;

function plainObject(value) {
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

function nonBlank(value) {
    return typeof value === 'string' && value.trim().length > 0;
}

function errorCode(json) {
    const code = plainObject(plainObject(json)?.error)?.code;
    return typeof code === 'string' && CODE.test(code) ? code : null;
}

const provider = Object.freeze({
    name: 'checknetworks',
    authenticationMode: 'apiKey',
    credentialSpec: Object.freeze({ mode: 'apiKey', keyVaultSecretName: KEY_VAULT_SECRET_NAME }),

    createRequest({ channel, endpoint, delivery, credential }) {
        if (!CHANNELS.has(channel)) throw new Error('unsupported channel');
        if (!nonBlank(credential?.secret)) throw new Error('missing token');
        // The nonce is Check Networks' idempotency key: a repeat answers as the
        // first did and sends nothing. Without it a retry could send twice.
        if (!nonBlank(delivery.nonce)) throw new Error('nonce is required');
        if (!nonBlank(delivery.phoneNumber) || !nonBlank(delivery.message)) {
            throw new Error('incomplete delivery');
        }
        const body = {
            channel,
            phoneNumber: delivery.phoneNumber,
            message: delivery.message,
            nonce: delivery.nonce,
            correlationId: nonBlank(delivery.correlationId) ? delivery.correlationId : delivery.messageId,
        };
        // The code exactly as Entra sent it, leading zeros and all.
        if (typeof delivery.otp === 'string' && delivery.otp.length > 0) body.otp = delivery.otp;
        if (nonBlank(delivery.locale)) body.locale = delivery.locale;
        if (nonBlank(delivery.tenantId)) body.tenantId = delivery.tenantId;
        if (Number.isInteger(delivery.ttlSeconds) && delivery.ttlSeconds > 0) {
            body.ttlSeconds = delivery.ttlSeconds;
        }
        const riskContext = {};
        for (const field of ['scenario', 'ipAddress']) {
            const value = delivery.riskContext?.[field];
            if (typeof value === 'string') riskContext[field] = value;
        }
        if (Object.keys(riskContext).length > 0) body.riskContext = riskContext;

        return {
            url: endpoint,
            method: 'POST',
            headers: {
                Authorization: ['Bearer', credential.secret].join(' '),
                'Content-Type': 'application/json',
                Accept: 'application/json',
            },
            body: JSON.stringify(body),
        };
    },

    interpretResponse(response) {
        const providerHttpStatus = response.providerHttpStatus;
        let outcome = OUTCOME.FAIL;
        let statusRecognized = DOCUMENTED.has(providerHttpStatus);
        let providerStatusName = errorCode(response.json);
        let providerMessageId = null;

        if (providerHttpStatus === 200) {
            const result = plainObject(plainObject(response.json)?.result);
            const accepted = response.validJson && result?.status === 'accepted';
            outcome = accepted ? OUTCOME.CONTINUE : OUTCOME.FAIL;
            statusRecognized = accepted;
            providerStatusName = accepted ? 'accepted' : null;
            providerMessageId = accepted && typeof result.id === 'string' ? result.id : null;
        } else if (providerHttpStatus === 422) {
            // Every 422 from POST /otp is the integration's policy refusing the code.
            outcome = OUTCOME.BLOCK;
            providerStatusName ??= 'refused';
        }

        return new ProviderResult({
            outcome,
            statusRecognized,
            providerHttpStatus,
            providerMessageId,
            providerStatusName,
            failureReason: outcome === OUTCOME.BLOCK ? 'provider_blocked' : classifyFailure({
                providerHttpStatus,
                outcome,
                statusRecognized,
                validJson: response.validJson,
            }),
            // Our own 504 is a timeout as Entra means it: the code may have gone.
            httpStatus: providerHttpStatus === 504 ? 504 : endpointHttpStatus(outcome, providerHttpStatus),
        });
    },
});

module.exports = provider;
