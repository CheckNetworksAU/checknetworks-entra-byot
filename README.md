# Check Networks for Microsoft Entra ID SMS and voice codes

Microsoft Entra ID sign-in and password-reset codes by SMS and by voice call,
sent by [Check Networks](https://help.checknetworks.tools/more-services/entra-sms-mfa/)
through Bring Your Own Telephony (BYOT).

This repository is Check Networks' fork of Microsoft's
[ExternalPhoneProvider-AzureFunction-Sample](https://github.com/Azure-Samples/ExternalPhoneProvider-AzureFunction-Sample).
It adds one provider, `checknetworks`, to Microsoft's Azure Function: you
deploy the Function in your own Azure subscription, Entra ID calls it with
each code, and the Function passes the code to Check Networks, which sends
it by SMS or reads it out in a voice call. Everything else, including how
Entra ID's requests are checked and decrypted, is Microsoft's sample,
unchanged. Check Networks never sees your Function's keys.

What Check Networks adds:

- `javascript/src/functions/providers/checknetworks.js`, the adapter, for
  both SMS and voice. JavaScript is the only runtime it supports.
- `setup/providers/checknetworks.json`, its provider profile, and its entry
  in `setup/providers/catalog.json`.
- `javascript/test/checknetworks.test.js`, its tests, against the recorded
  answers in `tests/fixtures/checknetworks.json`.
- Two small changes to the shared Function, so that an adapter receives the
  request's nonce, Entra tenant ID and time to live: Check Networks uses the
  nonce so a repeated request never sends a second code.

Each release is tagged `v<version>`. The repository's GitHub Actions build
the Function package for each release (`released-package.zip`, with its
`SHA256SUMS.txt`), as Microsoft's provider guide describes.

## Before you start

You need a Check Networks account with SMS, and an Entra MFA integration set
up in the Check Networks portal, under SMS. The integration holds your Entra
tenant ID and the sender your codes come from, and issues the token this
Function uses. The portal shows the token once.

## Set it up

The Check Networks portal shows this command with the release to use filled
in. Run it in Azure Cloud Shell (PowerShell):

```powershell
$repository = 'CheckNetworksAU/checknetworks-entra-byot'
$revision   = '<the release commit the Check Networks portal shows>'

Invoke-WebRequest `
    -Uri "https://raw.githubusercontent.com/$repository/$revision/setup/Setup-Epp.ps1" `
    -OutFile .\Setup-Epp.ps1

# Review the downloaded script before running it.
.\Setup-Epp.ps1 -SourceRepository $repository -SourceRef $revision `
    -Provider checknetworks -Language javascript
```

Setup asks for your tenant, subscription, application, Azure region and
hosting plan. Choose **Australia East**, close to Check Networks, so a code
is answered well inside Entra ID's time limit.

Then:

1. **Add the token.** In the Azure portal, open the Key Vault setup created,
   then **Secrets**, `checknetworks-api-token`. Select **New Version**, paste
   the token from the Check Networks portal, and make sure the version is
   enabled. To replace the token, issue a new one in the portal and add it as
   a new version here.
2. **Validate** with an evaluation request. It checks that Entra ID can reach
   and decrypt to your Function, and does not call Check Networks.
3. **Test** SMS and voice codes to your own phone.
4. **Turn it on** in Entra ID's SMS and Voice authentication method policies.

The Check Networks help article covers each step, the Graph settings, the
limits on destinations and volume, and what each refusal means:
https://help.checknetworks.tools/more-services/entra-sms-mfa/

## What the Function answers Entra ID

| Check Networks answers | The Function answers |
| --- | --- |
| `200`, accepted | `200`: accepted, not yet delivered |
| `400`, or `401`/`403` (the token is revoked, expired or not for codes) | `400` |
| `422`: the integration is paused, the destination is not allowed, the monthly cap is reached, or the sender is blocked | `422` `provider_blocked` |
| `429`: too many codes to the number or from the integration | `429` |
| `502`: the send failed | `502` |
| `504`, or no answer within 1500 ms | `504`: check before a retry, because the code may have gone |

## Support

support@checknetworks.com.au. Quote the Function's `correlationId` and the
time of the request.

Microsoft's own documentation for the sample is in `docs/` and `TECHNICAL.md`.
