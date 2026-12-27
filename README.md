# Quiposa Audit Action

**Free, passive security and checkout-readiness checks for AI-built apps** made with Lovable, Bolt, Cursor, v0 and Supabase.

Add one step to your GitHub workflow and get a Markdown report in the Actions Job Summary: exposed frontend secrets, test-mode checkout keys, public source maps, missing security headers and Supabase usage notes. **No secrets, tokens or paid APIs required.**

Maintained by **Quiposa** · [launchlatam.pages.dev/en](https://launchlatam.pages.dev/en/)

> **100% passive.** The Action only reads what any visitor can already download (read-only `GET` requests to the URL you provide) or reads files in your checked-out repository. It never mutates data, never signs in, never queries private Supabase tables, and never runs intrusive or exploit tests. Use it only on apps and repositories you own or are authorized to review.

## Quick start

Create `.github/workflows/quiposa-audit.yml` in your repository:

```yaml
name: Quiposa audit
on:
  push:
  pull_request:
  workflow_dispatch:
  schedule:
    - cron: '0 9 * * 1' # every Monday 09:00 UTC

permissions:
  contents: read

jobs:
  quiposa-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Scan the checked-out repository (source, migrations, built output)
      - uses: quiposa/quiposa-audit-action@v1
        with:
          fail-on: high

      # Or scan your deployed app URL (uncomment and set your URL)
      # - uses: quiposa/quiposa-audit-action@v1
      #   with:
      #     url: 'https://your-app.example.com'
      #     fail-on: high
```

Works out of the box on GitHub-hosted `ubuntu-latest` runners. It is a composite Action that uses the Node.js runtime already installed on the runner (Node 18+), with zero dependencies and no install step.

## What it checks

### Deployed URL (`url` input)

| Check | Severity |
|---|---|
| Supabase `service_role` key exposed in HTML or first-party JS bundles (including JWTs whose role claim is `service_role`, and `VITE_`/`NEXT_PUBLIC_` assignments) | HIGH |
| Supabase secret key `sb_secret_` exposed | HIGH |
| Stripe live secret key `sk_live_` / `rk_live_` exposed | HIGH |
| Mercado Pago access token `APP_USR-` exposed | HIGH |
| AI provider secret keys (`sk-...`), AWS access key IDs, private key blocks | HIGH |
| HTTPS missing or downgraded to HTTP | HIGH |
| Stripe test secret key `sk_test_` / `rk_test_` exposed | MEDIUM |
| Test-mode checkout keys on the live site: Stripe `pk_test_`, Mercado Pago `TEST-` public keys | MEDIUM |
| Public source maps (`sourceMappingURL` references or `.js.map` files that are publicly accessible) | MEDIUM |
| Missing `Content-Security-Policy` (CSP) header | MEDIUM |
| Missing `X-Frame-Options` (or CSP `frame-ancestors`) | LOW |
| Missing `X-Content-Type-Options`, `Strict-Transport-Security` (HSTS), `Referrer-Policy` | LOW |
| Supabase project URL, anon key or `sb_publishable_` key detected | INFO |

The Supabase INFO notes are not vulnerabilities: the anon/publishable key is public by design. Whether your data is protected depends on **Row Level Security (RLS)**, which cannot be verified from the outside and **requires an authorized review**.

### Repository (`path` input, or default when no `url` is given)

| Check | Severity |
|---|---|
| Committed `.env` files containing secrets | HIGH |
| Exposed secret keys listed above (`service_role`, `sb_secret_`, `sk_live_`, etc.) | HIGH |
| Supabase SQL migrations creating tables without `ENABLE ROW LEVEL SECURITY` | HIGH |
| Wide-open write policies (`USING (true)` / `WITH CHECK (true)` on INSERT/UPDATE/DELETE/ALL) | HIGH |
| Payment webhook handlers (Stripe / Mercado Pago) without signature verification | HIGH |
| Source maps present in committed build output (`dist`, `build`, `out`) | LOW |

Detected secrets are always **redacted** in logs, outputs and the Job Summary.

## Inputs

| Input | Default | Description |
|---|---|---|
| `url` | `''` | Public `https://` URL of your deployed app. If omitted, the checked-out repository is scanned. |
| `path` | `''` | Local directory to scan. Defaults to the repository root when no `url` is given. Set both `url` and `path` to scan both. |
| `fail-on` | `high` | `high`: fail on HIGH findings. `medium`: fail on HIGH or MEDIUM findings. `none`: report only, never fail. |
| `report-path` | `quiposa-audit-report.json` | Where to write the JSON report. |

## Outputs

| Output | Description |
|---|---|
| `score` | Readiness score from 0 to 100 |
| `high-count` | Number of HIGH findings |
| `medium-count` | Number of MEDIUM findings |
| `low-count` | Number of LOW findings |
| `findings-count` | Total findings, including INFO notes |
| `report-path` | Path to the JSON report |
| `result` | `pass` or `fail`, according to `fail-on` |

Example using outputs:

```yaml
- uses: quiposa/quiposa-audit-action@v1
  id: quiposa
  with:
    url: 'https://your-app.example.com'
    fail-on: none
- run: echo "Score ${{ steps.quiposa.outputs.score }} / result ${{ steps.quiposa.outputs.result }}"
```

## Example Job Summary

Generated from a local mock app with deliberately planted issues:

```markdown
## Quiposa Security & Checkout Readiness Audit

### Target: `https://127.0.0.1:40415/bad/` (url)

- **Score:** 4/100
- **Findings:** 3 high · 3 medium · 4 low · 2 info
- **HTTP status:** 200 · first-party JS assets scanned: 1

| Severity | Finding | Location | Evidence / note |
|---|---|---|---|
| HIGH | Stripe live secret key (sk_live_/rk_live_) exposed | `https://127.0.0.1:40415/assets/index-abc.js` | sk_live_...FGH |
| HIGH | Supabase secret key (sb_secret_) exposed | `https://127.0.0.1:40415/assets/index-abc.js` | sb_secre...bcd |
| HIGH | Supabase service_role JWT exposed (role claim = service_role) | `https://127.0.0.1:40415/assets/index-abc.js` | eyJhbGci...GVy (project abcdefghijklmnopqrst) |
| MEDIUM | Missing Content-Security-Policy (CSP) header | `https://127.0.0.1:40415/bad/` | Add a CSP to limit which scripts and origins can run on your pages. |
| MEDIUM | Stripe test publishable key (pk_test_) found: checkout may still be in test mode | `https://127.0.0.1:40415/assets/index-abc.js` | pk_test_...Y99 |
| MEDIUM | Public source map accessible (2 source files) | `https://127.0.0.1:40415/assets/index-abc.js.map` | Source maps expose your original source code. Disable production source maps or restrict access to .map files. |
| LOW | Missing X-Content-Type-Options: nosniff header | `https://127.0.0.1:40415/bad/` | Send X-Content-Type-Options: nosniff. |
| LOW | Missing Referrer-Policy header | `https://127.0.0.1:40415/bad/` | Send a Referrer-Policy such as strict-origin-when-cross-origin. |
| LOW | Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors) | `https://127.0.0.1:40415/bad/` | Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors. |
| LOW | Missing Strict-Transport-Security (HSTS) header | `https://127.0.0.1:40415/bad/` | Send Strict-Transport-Security: max-age=31536000; includeSubDomains. |
| INFO | Supabase anon key detected (public by design) | `https://127.0.0.1:40415/assets/index-abc.js` | project ref: abcdefghijklmnopqrst |
| INFO | Supabase project URL detected | `https://127.0.0.1:40415/assets/index-abc.js` | project ref: abcdefghijklmnopqrst |

<details><summary>Suggested fixes</summary>

- **Stripe live secret key (sk_live_/rk_live_) exposed:** Revoke/rotate the key in the Stripe dashboard and keep it only in server-side secrets.
- **Supabase secret key (sb_secret_) exposed:** Supabase secret keys bypass Row Level Security. Revoke it and use it only on the server.
- **Supabase service_role JWT exposed (role claim = service_role):** The service_role key bypasses RLS. Rotate it in Supabase > Settings > API and keep it only on the server.
- **Missing Content-Security-Policy (CSP) header:** Add a CSP to limit which scripts and origins can run on your pages.
- **Stripe test publishable key (pk_test_) found: checkout may still be in test mode:** If this is your production site, switch to live keys and confirm that live webhooks are configured and verified. Test keys cannot collect real payments.
- **Public source map accessible (2 source files):** Source maps expose your original source code. Disable production source maps or restrict access to .map files.
- **Missing X-Content-Type-Options: nosniff header:** Send X-Content-Type-Options: nosniff.
- **Missing Referrer-Policy header:** Send a Referrer-Policy such as strict-origin-when-cross-origin.
- **Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors):** Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.
- **Missing Strict-Transport-Security (HSTS) header:** Send Strict-Transport-Security: max-age=31536000; includeSubDomains.

</details>

> Supabase detected: RLS status cannot be verified passively and requires an authorized review.

**fail-on:** `high` → ❌ threshold reached

---

_100% passive automated check (read-only GET requests / local file reads). Not a manual audit or penetration test. Secrets are redacted._

**Next step:** [Free 3-minute passive scan](https://launchlatam.pages.dev/en/#escaneo) · [24h Security & Checkout Audit: USD 199](https://launchlatam.pages.dev/en/security-audit-24h/) · [Quiposa](https://launchlatam.pages.dev/en/)

> **24h audit or you pay USD 0** — and if we don't find at least one verifiable medium- or high-severity real risk (open or missing RLS policies, exposed secret keys, checkout/webhook failures, or missing critical server-side validations; excluding isolated minor header notices), you get a 100% refund.
```

## Limitations

- Automated passive checks are a first pass, not a manual audit or penetration test.
- RLS policies, webhook verification on the live backend, and server-side authorization cannot be confirmed from public assets alone.
- Only first-party JavaScript referenced by the scanned page is fetched (up to 25 files).

## Next step with Quiposa

- **Free 3-minute passive scan:** [launchlatam.pages.dev/en/#escaneo](https://launchlatam.pages.dev/en/#escaneo)
- **24h manual Security & Checkout Audit (USD 199):** [launchlatam.pages.dev/en/security-audit-24h](https://launchlatam.pages.dev/en/security-audit-24h/)

> **24h audit or you pay USD 0 — and if we don't find at least one verifiable medium- or high-severity real risk (open or missing RLS policies, exposed secret keys, checkout/webhook failures, or missing critical server-side validations; excluding isolated minor header notices), you get a 100% refund.**

More from Quiposa: [launchlatam-audit CLI](https://github.com/quiposa/launchlatam-audit) · [launchlatam-mcp server](https://github.com/quiposa/launchlatam-mcp)

Contact: quiposaglobal@gmail.com

## License

MIT © 2026 Quiposa. See [LICENSE](LICENSE).
