# Alleosterix

Bilingual company website and static credential verification portal for GitHub Pages.

## Deploy
Repository Settings → Pages → Build and deployment → Deploy from a branch → main → /docs → Save.
The site is served at https://mikzielinski.github.io/Alleosterix/.

## Certificates
The public site has no participant directory. Personal data and source PDFs/PNGs must stay outside the public repository unless approved for publication. The generator only processes explicitly approved records. It preserves original PDFs and PNGs without redrawing or recompressing them. Do not commit the input manifest, private source files, or a standalone signature.

1. Copy scripts/manifest.example.json to a private location and enter the actual course/recipient data, original paths, and an unpredictable token generated e.g. with python -c "import secrets; print(secrets.token_hex(24))".
2. Set publish=true only for certificates approved for public disclosure. Run:
   python3 scripts/generate.py /path/to/private/manifest.json --base-url https://mikzielinski.github.io/Alleosterix/
3. Inspect the generated docs/certificates/<token>/ before committing approved pages. Each contains per-language HTML, original assets, credential.json and SHA-256 hashes. The link can be distributed to the participant.
4. To revoke, change status to revoked in the private manifest and regenerate. Revocation is a portal status, not deletion of already downloaded files. To withdraw a page, remove its folder from the deployed site; remember that previous public Git history may still retain data.
5. For LinkedIn previews use the individual public page URL; the static Open Graph metadata points to its certificate PNG.

The token is an unguessable locator, not authentication. GitHub Pages and the GitHub repository are public. Certificate verification is issuer-published information, not a cryptographic signature or identity proof.

## Local review
python3 -m http.server 8000 --directory docs
