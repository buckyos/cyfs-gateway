# Optional ACME external account binding

Use this option to register an ACME account with a CA that supports [external account binding (RFC 8555 §7.3.4)](https://www.rfc-editor.org/rfc/rfc8555#section-7.3.4). Existing configurations without `acme.eab` keep their current issuer selection, account file and registration flow.

## Google Public CA example

Start with a test deployment and an isolated identity store. The staging CA issues untrusted certificates. Keep the existing hosts and DNS provider configuration. Add the following fields under the same `acme` section.

```yaml
acme:
  issuer: https://dv.acme-v02.test-api.pki.goog/directory
  account: admin@example.com
  eab:
    credential_path: /run/secrets/gateway/eab.json
```

Use the [Google Public CA instructions](https://docs.cloud.google.com/certificate-manager/docs/public-ca-tutorial) to provision a fresh secret for the matching environment. Production uses `https://dv.acme-v02.api.pki.goog/directory`. The gateway requires an explicit HTTPS issuer for EAB. The operator supplies the credential file separately. Its JSON format is shown below with placeholders.

```json
{"keyId":"<EAB key id>","b64MacKey":"<base64url MAC key>"}
```

The aliases `kid` and `hmac_key` are accepted. Restrict access to the gateway service account. Keep secrets out of gateway YAML, logs and version control. Google allows one registration per EAB secret and expires unused secrets after seven days.

## Account lifecycle

* The gateway reads the credential file when a new registration is needed. It binds the account public key with HS256 and saves the account URL returned by the CA. The gateway does not create or distribute EAB secrets.
* Keep the `eab` section configured after registration. You can remove the one-time credential file after confirming registration. Back up the private account file `acme_eab_<sha256-of-directory-url>.json` in the gateway certificate keystore. Each exact directory URL has its own file, separate from `acme_account.json`. Keep the account email stable.
* If registration was interrupted, the gateway looks up the saved key with `onlyReturnExisting` before trying another binding. A missing or invalid credential cannot trigger an unbound registration. Losing the account key requires a fresh registration.
* To revert, restore the previous issuer and remove the EAB section. Changing the issuer does not replace valid installed certificates immediately. The next order uses the configured issuer. There is no automatic failover.
