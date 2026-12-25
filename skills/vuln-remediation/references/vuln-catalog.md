# Vulnerability catalogue

The scanner's static rules only cover patterns someone already wrote a regex for. This file is
the reasoning surface: what to look for in the review queue, what evidence makes a finding real,
what the fix usually looks like, and where false positives hide.

Update this file when a new class appears (new model release, new protocol, new ecosystem
default). Each entry is deliberately short; the value is in the *evidence required* line.

A finding is only real when you can name **the input** and **the sink**, and the path between them.

---

## A. Execution and injection

### A1. SQL injection
- **Look for**: string-built queries (`f"…{x}"`, `"…" + x`, template literals, `.format`), ORM
  escape hatches (`raw`, `extra`, `text()` with interpolation), dynamic `ORDER BY`/column names.
- **Evidence**: the request/queue field that reaches the query, and the driver call it lands in.
- **Fix**: parameter binding. For identifiers, allowlist against known column names.
- **False positives**: query built from constants; identifiers validated by an allowlist upstream.

### A2. Command injection
- **Look for**: `shell=True`, `os.system`, `child_process.exec`, backticks, `Runtime.exec("sh -c")`,
  `system()` in PHP, unquoted variables in shell scripts.
- **Evidence**: the interpolated value and who controls it (filename, header, model output).
- **Fix**: argument arrays, no shell, allowlist of binaries, never pass user text as flags.
- **False positives**: shell invoked with a fully constant string.

### A3. Template / expression injection (SSTI)
- **Look for**: `render_template_string`, Jinja `Template(user_input)`, Handlebars compile of user
  data, SpEL/OGNL, Vue `v-html`, Angular `bypassSecurityTrustHtml`.
- **Evidence**: the template text itself is attacker-influenced (not just variables inside it).
- **Fix**: fixed template, data passed as context; sandboxed renderer if unavoidable.
- **False positives**: user data passed as a *variable* into a fixed template.

### A4. Deserialization
- **Look for**: `pickle`, `marshal`, `shelve`, `yaml.load` (unsafe loader), Java `ObjectInputStream`,
  .NET `BinaryFormatter`/`TypeNameHandling.Auto`, PHP `unserialize`, Ruby `Marshal.load`, `node-serialize`.
- **Evidence**: bytes from request, queue, cache or file; no signature check before load.
- **Fix**: data-only formats; restricted unpickler with class allowlist; HMAC over the payload.
- **False positives**: serialization of trusted, locally produced data with an integrity check.

### A5. Dynamic code evaluation
- **Look for**: `eval`, `exec`, `new Function`, `vm.*`, `setTimeout(string)`, `compile(`,
  `ast.literal_eval` misuse, model output piped into any of these.
- **Evidence**: the string's origin. Model output counts as attacker-controlled.
- **Fix**: parse, do not evaluate. Dispatch tables over expression strings.
- **False positives**: evaluating constant literals in tests.

### A6. Path traversal and unsafe file handling
- **Look for**: `open(os.path.join(base, user))`, `send_file(user)`, `../` acceptance, archive
  extraction (`tarfile.extractall`, `zipfile.extractall`) without member validation, symlink following.
- **Evidence**: the parameter that selects a path, and whether it is canonicalised and prefixed.
- **Fix**: resolve and check `Path.resolve().is_relative_to(base)`; reject traversal; extract with
  member filters; never trust the client filename.
- **False positives**: path is an enum or an ID mapped server-side.

### A7. SSRF
- **Look for**: HTTP clients taking a URL from the request, webhook testers, image fetchers,
  PDF/screenshot renderers, model-invoked "fetch URL" tools.
- **Evidence**: the URL parameter; absence of scheme/host allowlist and redirect limits.
- **Fix**: allowlist destinations, block link-local/metadata ranges (169.254.169.254, ::1, RFC1918),
  disable redirects or re-validate each hop, egress proxy.
- **False positives**: URL is built from a constant base plus a validated path segment.

### A8. XXE and parser abuse
- **Look for**: XML parsers with external entities enabled, `lxml` defaults, `DocumentBuilderFactory`
  without secure processing, YAML/JSON bombs, deeply nested payloads.
- **Evidence**: parser configuration plus an endpoint that accepts the document.
- **Fix**: disable DTDs and external entities; cap size and depth; use `defusedxml`.
- **False positives**: parser already configured safe in one shared factory.

### A9. Prototype pollution (JS)
- **Look for**: recursive merge of request JSON into objects, `lodash.merge/set/defaultsDeep` with
  user paths, `Object.assign` deep helpers, `__proto__`/`constructor` keys accepted.
- **Evidence**: the merge call and the request body that reaches it.
- **Fix**: null-prototype objects, key denylist (`__proto__`, `prototype`, `constructor`), schema
  validation before merge.
- **False positives**: merges of trusted config only.

---

## B. Identity, authorisation and session

### B1. Broken object-level authorisation (IDOR)
- **Look for**: `get(id=request.params["id"])` without an owner/tenant filter; GraphQL node lookups;
  download endpoints; admin routes guarded only by UI.
- **Evidence**: the handler, the query, and the missing predicate.
- **Fix**: scope every query by the authenticated principal (or tenant); centralise the check.
- **False positives**: middleware enforces tenant scoping for the whole router — cite it.

### B2. Authentication bypass and logic
- **Look for**: `if user.is_admin or ...`, client-supplied roles, password reset tokens without
  single use, MFA checks that can be skipped by a second request, JWT `alg: none` acceptance,
  `verify=False` on JWTs, weak comparison (`==` on secrets), timing leaks.
- **Evidence**: the branch that skips the check, or the token field trusted from the client.
- **Fix**: server-side authorisation, single-use tokens with TTL, constant-time compare, explicit
  algorithm allowlist.
- **False positives**: test-only helpers clearly gated by environment.

### B3. Session and token handling
- **Look for**: long-lived tokens in localStorage, missing rotation, no revocation path, session
  fixation, cookies without `HttpOnly`/`Secure`/`SameSite`, tokens logged.
- **Evidence**: where the token is created, stored, and logged.
- **Fix**: httpOnly cookies or short-lived tokens with refresh rotation; revocation store; redact logs.
- **False positives**: internal service tokens with mTLS on a trusted network — still note it.

### B4. CSRF and state-changing GETs
- **Look for**: cookie-authenticated POST/PUT/DELETE without CSRF token or `SameSite`, state change
  on GET, permissive CORS with credentials (`Access-Control-Allow-Origin: *` + credentials).
- **Evidence**: the route, the auth mechanism, the missing protection.
- **Fix**: CSRF tokens or double-submit, `SameSite=Lax/Strict`, explicit CORS allowlist.
- **False positives**: token-auth-only APIs (no ambient cookie).

### B5. Mass assignment
- **Look for**: `Model(**request.json)`, `Object.assign(entity, body)`, serializers with `fields = "__all__"`.
- **Evidence**: the assignable fields and which ones are privileged (`is_admin`, `owner_id`, `balance`).
- **Fix**: explicit field allowlist per endpoint.
- **False positives**: DTOs that already enumerate fields.

---

## C. Data protection and cryptography

### C1. Committed credentials
- **Look for**: provider-token shapes, private key blocks, connection strings with passwords, `.env`
  committed, tokens in CI config, base64 "obfuscation".
- **Evidence**: file and line. The value is masked; never reproduce it.
- **Fix**: **rotate first**, then move to a secret store, then purge history. Deleting the line alone
  is not remediation.
- **False positives**: placeholders, documented example values, test fixtures with obvious dummies.

### C2. Crypto misuse
- **Look for**: ECB mode, static IVs, MD5/SHA-1 for integrity or passwords, `random` for tokens,
  home-grown crypto, key reuse across purposes, hard-coded keys, missing KDF parameters.
- **Evidence**: the algorithm call, the key source, and what the ciphertext protects.
- **Fix**: AEAD (AES-GCM/ChaCha20-Poly1305), random nonces, argon2/bcrypt/scrypt for passwords,
  `secrets`/`crypto.randomBytes` for tokens.
- **False positives**: checksums for cache keys or deduplication, where collisions are harmless.

### C3. Sensitive data exposure
- **Look for**: PII in logs, full card numbers, tokens in URLs, verbose errors to clients, debug
  endpoints, backups without encryption, analytics payloads with identifiers.
- **Evidence**: the logging/response call and the field reaching it.
- **Fix**: redaction at the boundary, structured logging with an allowlist of fields.
- **False positives**: synthetic data in tests.

### C4. TLS and transport
- **Look for**: `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`, pinned-to-nothing
  clients, HTTP URLs for credentials, disabled HSTS.
- **Evidence**: the client construction site.
- **Fix**: remove the bypass; fix the trust store; pin where the threat model warrants it.
- **False positives**: localhost-only development clients gated by env.

---

## D. Frontier classes (no advisory feed yet)

These are the reason a model pass exists. They change fastest; treat this section as living.

### D1. Direct prompt injection
- **Look for**: user text placed in the system/instruction channel, code that acts on instructions
  arriving inside fetched content, no separation between instructions and data, prompt templates
  built by concatenation.
- **Evidence**: the construction site and the privilege the resulting prompt has (tools, data access).
- **Fix**: static instructions; untrusted text in a user-role message with delimiters; treat model
  output as untrusted; enforce policy outside the model.
- **False positives**: a prompt that only echoes a constant.

### D2. Indirect prompt injection (RAG, web, files, tickets)
- **Look for**: retrieved documents, scraped pages, uploaded PDFs, issue bodies and email content fed
  into a model with tools; no provenance separation; model output triggering actions.
- **Evidence**: the ingestion path, the tool the model can call, and the missing confirmation step.
- **Fix**: mark retrieved content as data; constrain tools by policy; require human confirmation for
  irreversible actions; least-privilege tool credentials.
- **False positives**: read-only summarisation with no tool access and no secret exposure.

### D3. Excessive agency / tool-call authority
- **Look for**: tool registries that include shell, filesystem, HTTP or database access; tools
  selected by the model without server-side authorisation; one shared credential for all users;
  unbounded loops and spend.
- **Evidence**: the tool definition, the credential scope, and who can trigger the agent.
- **Fix**: per-action authorisation on the server, allowlisted tools, per-user credentials, budgets
  and rate limits, confirmation for destructive actions.
- **False positives**: a local developer tool that cannot be reached by others — still document it.

### D4. Model output used as code, SQL, HTML, shell or a URL
- **Look for**: `eval`, `exec`, `query(...)`, `innerHTML`, `subprocess`, `open()` fed by model text;
  "the model returns JSON" without schema validation; function-call arguments trusted verbatim.
- **Evidence**: the exact sink and the model call that feeds it.
- **Fix**: schema-validate, parse as data, never execute; encode on output; validate tool arguments
  server-side.
- **False positives**: output only displayed as text in an escaped context.

### D5. MCP and agent-tool supply chain
- **Look for**: `npx -y <server>` in configs, unpinned MCP servers, servers reading local files or
  forwarding credentials, tool descriptions that instruct the model (tool poisoning), servers
  installed from unknown publishers.
- **Evidence**: the config file and the command/version it runs.
- **Fix**: pin versions, vendor and review servers, least-privilege credentials, separate trust
  boundaries per server.
- **False positives**: a pinned, internally published server with a reviewed manifest.

### D6. Vector store and embedding tenancy
- **Look for**: one collection shared across tenants, no metadata filter on retrieval, embedding
  endpoints that accept arbitrary text, PII retained in vectors, no deletion path.
- **Evidence**: the query that retrieves and its filter.
- **Fix**: per-tenant namespaces or mandatory metadata filters; retention and deletion policy.
- **False positives**: single-tenant deployments — state the assumption.

### D7. Hallucinated and typosquatted dependencies (slopsquatting)
- **Look for**: packages suggested by a model and added without review, names one edit away from a
  popular package, very new packages with no repository, `postinstall` scripts, dependency confusion
  between internal and public registries.
- **Evidence**: the manifest line, the registry metadata (age, maintainers, downloads), the install hook.
- **Fix**: verify the package exists and is the intended one; pin and lock; scope internal packages;
  disable install scripts where possible.
- **False positives**: a well-known package with a slightly unusual name.

### D8. CI/CD and build supply chain
- **Look for**: actions pinned to tags/branches, `pull_request_target` with checkout of PR code,
  secrets exposed to fork builds, `curl | sh`, self-hosted runners on public repos, over-broad
  `GITHUB_TOKEN` permissions, artifacts published without provenance.
- **Evidence**: the workflow line and the secret/permission it exposes.
- **Fix**: pin actions to SHAs, minimal `permissions:`, no secrets on untrusted triggers, signed
  artifacts and provenance.
- **False positives**: an internal runner with no secrets and a read-only token.

### D9. Container and deployment hardening
- **Look for**: `USER root`, `--privileged`, host mounts, secrets in build args or image layers,
  `latest` tags in production manifests, missing resource limits, world-writable volumes.
- **Evidence**: the Dockerfile/compose/manifest line and what it grants.
- **Fix**: non-root user, read-only root filesystem, dropped capabilities, secret mounts, digest pins.
- **False positives**: development compose files — say which environment applies.

### D10. Cryptographic migration risk (harvest-now)
- **Look for**: RSA/ECDH key exchange for long-lived confidentiality, static long-term keys, no
  crypto-agility (algorithm names hard-coded in storage or protocols).
- **Evidence**: the protocol/serialization that would have to change.
- **Fix**: crypto-agility plan, hybrid post-quantum KEM where libraries allow, inventory of
  long-lived secrets.
- **False positives**: short-lived session keys with no long-term confidentiality requirement.

### D11. Availability and resource exhaustion
- **Look for**: user-supplied regexes (ReDoS), unbounded pagination, zip/decompression bombs, large
  JSON bodies, model context flooding (token-cost DoS), expensive queries without limits.
- **Evidence**: the input and the missing cap.
- **Fix**: input limits, safe regex engines or timeouts, pagination caps, per-principal quotas.
- **False positives**: internal batch endpoints with fixed input sizes.

---

## Evidence quality bar

A finding earns a place in the PR when all of these are true:

1. A concrete file and line, read by the agent, not inferred from a filename.
2. A named source of attacker control (request field, header, queue message, uploaded file, model output).
3. A named sink (query, exec, render, fetch, file write, log).
4. A statement of preconditions (authenticated? admin? feature flag?).
5. A fix that removes the sink rather than hiding it.

If any item is missing, either keep digging or drop the finding and record it as reviewed-clean.
