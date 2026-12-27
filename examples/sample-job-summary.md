## Quiposa Security & Checkout Readiness Audit

### Target: `https://127.0.0.1:36549/bad/` (url)

- **Score:** 4/100
- **Findings:** 3 high · 3 medium · 4 low · 2 info
- **HTTP status:** 200 · first-party JS assets scanned: 1

| Severity | Finding | Location | Evidence / note |
|---|---|---|---|
| HIGH | Stripe live secret key (sk_live_/rk_live_) exposed | `https://127.0.0.1:36549/assets/index-abc.js` | sk_live_...FGH |
| HIGH | Supabase secret key (sb_secret_) exposed | `https://127.0.0.1:36549/assets/index-abc.js` | sb_secre...bcd |
| HIGH | Supabase service_role JWT exposed (role claim = service_role) | `https://127.0.0.1:36549/assets/index-abc.js` | eyJhbGci...GVy (project abcdefghijklmnopqrst) |
| MEDIUM | Missing Content-Security-Policy (CSP) header | `https://127.0.0.1:36549/bad/` | Add a CSP to limit which scripts and origins can run on your pages. |
| MEDIUM | Stripe test publishable key (pk_test_) found: checkout may still be in test mode | `https://127.0.0.1:36549/assets/index-abc.js` | pk_test_...Y99 |
| MEDIUM | Public source map accessible (2 source files) | `https://127.0.0.1:36549/assets/index-abc.js.map` | Source maps expose your original source code. Disable production source maps or restrict access to .map files. |
| LOW | Missing X-Content-Type-Options: nosniff header | `https://127.0.0.1:36549/bad/` | Send X-Content-Type-Options: nosniff. |
| LOW | Missing Referrer-Policy header | `https://127.0.0.1:36549/bad/` | Send a Referrer-Policy such as strict-origin-when-cross-origin. |
| LOW | Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors) | `https://127.0.0.1:36549/bad/` | Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors. |
| LOW | Missing Strict-Transport-Security (HSTS) header | `https://127.0.0.1:36549/bad/` | Send Strict-Transport-Security: max-age=31536000; includeSubDomains. |
| INFO | Supabase anon key detected (public by design) | `https://127.0.0.1:36549/assets/index-abc.js` | project ref: abcdefghijklmnopqrst |
| INFO | Supabase project URL detected | `https://127.0.0.1:36549/assets/index-abc.js` | project ref: abcdefghijklmnopqrst |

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

