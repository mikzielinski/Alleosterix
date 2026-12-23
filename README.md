# Alleosterix

Company website: https://mikzielinski.github.io/Alleosterix/ (GitHub Pages, main /docs).

## Credentials — deployment (Cloudflare)

The Worker implements private recipient access via email + certificate ID + single-use
10-minute OTP, separate OTP-confirmed publication consent, withdrawal and admin issuance.
The OTP is evidence of mailbox control and consent, not a qualified digital signature.
Original PDF/PNG assets are stored in private R2, recipient data in D1, never in Git.
The legacy static generator in scripts/ is retained for reference; do not use it to publish participant data.

### One-time prerequisites

- Active Cloudflare account with the alleosterix.pl DNS zone managed there.
- Cloudflare Workers Free, D1 and R2 (R2 may require billing setup; monitor free allowance).
- Proton custom-domain sender YOUR_SMTP_SENDER and a dedicated SMTP token.
- Cloudflare Zero Trust Access: create a self-hosted application for
  credentials.alleosterix.pl/admin, credentials.alleosterix.pl/admin/* and
  credentials.alleosterix.pl/api/admin/* in the same application (same AUD).
  Allow only YOUR_ADMIN_EMAIL; use an identity provider enforcing MFA.
  Record the team domain (https://TEAM.cloudflareaccess.com) and application AUD.

### Deploy from a trusted terminal

Install Node.js LTS if necessary. Clone this repository, then:

```sh
cd Alleosterix/worker
cp wrangler.example.toml wrangler.toml
npx wrangler@latest login
npx wrangler@latest d1 create alleosterix-credentials
npx wrangler@latest r2 bucket create alleosterix-credentials-private
```

Set database_id, ACCESS_TEAM, ACCESS_AUD, ADMIN_EMAIL and SMTP_USER in local wrangler.toml. Do not commit this file.
Ensure the R2 bucket has no public access. Ensure the custom domain is not already in use.
Then:

```sh
npx wrangler@latest d1 migrations apply alleosterix-credentials --remote
npx wrangler@latest deploy
npx wrangler@latest secret put SMTP_TOKEN
openssl rand -hex 32 | npx wrangler@latest secret put OTP_HMAC_KEY
```

The token is entered only in the Wrangler prompt or the Worker encrypted secret UI.
Never put the token in plaintext variables, Git, screenshots or chat.
Worker refuses administrative requests without a valid Access JWT for the configured user.
Confirm the domain and TLS certificate in Workers & Pages > worker > Settings > Domains & Routes.
Test login, publication and withdrawal with a synthetic record and your own email before real import.
Publication is a public link; withdrawal disables access at the origin but cannot erase
third-party copies/downloads or social network caches.

### Use

- Participant: https://credentials.alleosterix.pl/
- Admin: https://credentials.alleosterix.pl/admin
- Import original PNG and PDF unchanged, or create new credentials with the browser generator.
- Import real records privately only, after smoke testing and setting appropriate privacy terms.
- Monitor Workers, D1, R2 usage and backups. SMTP delivery and social previews require live verification.

### Local tests

```sh
node --test worker/tests/*.test.mjs
```

Tests use mock email/Access/storage and local SQLite; they don't send real mail or deploy.

### Upgrade: LinkedIn skills and original-file batch imports

For an existing deployment, keep the current local wrangler.toml and secrets. Apply
D1 migrations **before** deploying the updated Worker:

```sh
cd worker
npx wrangler@latest d1 migrations apply alleosterix-credentials --remote
npx wrangler@latest deploy
```

The optional `skills` field accepts semicolon-separated names (max. 15).
New publication consent covers skills as well as certificate assets. Existing
certificates keep their previous consent and have an empty skills list.
LinkedIn's add-certificate link does not prefill skills or multimedia: the public
certificate page supplies individual skill-copy buttons, PNG download and image URL.
Use the separate "Import oryginałów" form with the same CSV columns and a directory
of original `ID_PL.pdf`, `ID_PL.png`, `ID_EN.pdf`, `ID_EN.png` files.
All imported records are private until the recipient explicitly publishes them.
Never commit the CSV (including personal emails) or original certificate files.

The admin registry includes a private audit timeline (Europe/Warsaw display, UTC in details), with 50 events per page and stored consent version, text and document hash. The audit records are unchanged.

### Upgrade: sharing cards, QR and LinkedIn branding

Published certificates now have PL/EN views, a 1200×630 PNG social preview,
a downloadable verification QR and suggested posts in both languages.
Original PDF/PNG files remain unchanged. Social images and QR codes are
generated on demand by the Worker with no third-party service; they are
available only while the certificate is published and active.
Withdrawal still cannot remove an external cached preview or downloaded copy.
No new migration or Worker secret is required for this upgrade.

For the LinkedIn issuer logo, add the existing Alleosterix LinkedIn Page's
**numeric company ID** (not its vanity slug) to your local `worker/wrangler.toml`
under `[vars]`:

```toml
LINKEDIN_COMPANY_ID = "123456789" # replace example with the actual Page ID
```

If absent, the add-to-profile link continues to send the plain issuer name.
LinkedIn may change its form prefilling behavior; skills and media are manual.
The copy controls and downloadable images remain available even if prefilling fails.
Redeploy with `npx wrangler@latest deploy` in the worker directory.
