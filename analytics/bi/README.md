# Embedded dashboard grants

The schedule adapter stores schedule metadata only. Grant issuance is explicit,
and produces a short-lived RS256 JWT. It does not generate a bearer token when a
schedule is created, listed, updated, or replayed. Local verification uses a
configured RSA public key, a pinned algorithm and key ID, an embed-specific type,
and fixed issuer and audience. The signed grant names the authenticated subject
and only the requested permitted widgets. The current tenant/schedule version
must still match; updates or deletion invalidate older grants on this verifier.

The host must resolve an authenticated principal and authorize access to the
tenant and schedule before issuance or redemption. Supply dedicated production
keys through the service's secret manager and validate the profile with the R37
owner. Never put grants on the URL, in logs, in WAL, or in public caches. Treat
the result as a short-lived bearer credential and use a no-store response. The
local WAL is not a distributed revocation store. Deploy the same trusted issuer,
audience, and public-key selection across replicas and plan key rotation before
production.

The retired preview format is not issued or verified by this module. Old WAL
frames can still contain retired credentials. Do not reuse their preview key;
treat those files and backups as sensitive and follow the retention policy.
No historical data is automatically rewritten.

Use the established JWT library; see [JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html).
This code does not mount a live R37 endpoint or establish provider compatibility.
Still needed: confirm the OWN-15 client claim contract, mount an authenticated
host issuance and embed route, connect persistent report scheduling, verify
actual widget rendering and outage behavior, and measure the <250 ms P95 target.
