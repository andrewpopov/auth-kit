# auth-kit project guidelines

Authentication primitives: password hashing, opaque and single-use tokens, refresh-session rotation with reuse detection, and provider-neutral OIDC external-identity binding, plus `/conformance` suites for real store adapters. Zero runtime dependencies. Its sibling `authz-kit` answers what a user may do.

## Commands and gates

Run everything through `lane run --repo auth-kit --lane default -- <cmd>` (`~/proj/CLAUDE.md`, *Tests and lanes*); the pre-push hook below runs bare, as the fast kit packages do.

| Command | What it does |
|---|---|
| `npm ci` | install from the lockfile |
| `npm run hooks` | once per clone: `git config core.hooksPath .githooks` |
| `npm run typecheck` | `tsc --noEmit -p tsconfig.typecheck.json` |
| `npm test` | `vitest run` (one file: `npx vitest run src/__tests__/<name>.test.ts`) |
| `npm run compile` | `tsc` into the committed `dist/` |
| `npm run verify:dist-fresh` | fails when `dist/` is stale against `src/` |
| `npm run verify:pack` | packs the tarball, installs it in a throwaway project, checks CJS and ESM named exports |
| `npm run verify` | the typecheck, test, compile, `verify:dist-fresh` and `verify:pack` rows above in one chain; the gate before calling work done |

`.githooks/pre-push` runs `npm install --prefer-offline` (fails if the lockfile changes), `deploy-kit verify-pins`, then `npm run verify`. `git push --no-verify` is the only bypass; use it for a WIP or docs-only branch, never to get past a red check.

Release: a change touching `src/` ships a fragment (`npm run release:note -- --kind <kind> --slug <slug> --summary "..."`; `npm run release:hygiene -- --base origin/main` checks it); `npm run release:cut` bumps the version and `CHANGELOG.md`. Steps in `RELEASING.md`.

## Architecture rules

- Stateful protocols run against injected ports (`RefreshTokenStore`, `SingleUseTokenStore`, `ExternalIdentityStore`); auth-kit owns the algorithm, never the storage engine, user CRUD, RBAC, JWT library or cookies.
- `rotate`, `consume` and the identity bind/claim methods are atomic decide-and-act calls inside the store; never split a decision and its action across two store calls (the 0.2.0 TOCTOU, see `CHANGELOG.md`).
- bcrypt is injected (`BcryptLike`), never bundled; the `/conformance` suites take `describe`/`it`/`expect` as parameters, never import a test runner (vitest is ESM-only and would break CJS consumers).
- Passing a conformance suite against an in-memory store proves nothing about a real adapter's atomicity.
- `resolveExternalIdentity` never auto-links a verified local account by email; email authority is a property of the (issuer, address) pair.
- Invalid security policy (bcrypt rounds, TTL, grace) throws `AuthPolicyError` before any credential or state is issued.
- Raw tokens are returned once; only SHA-256 hashes are persisted.

## Conventions

- TypeScript, `src/` compiled to `dist/` with `tsc`; `dist/` is committed and `verify:dist-fresh` enforces it, so run `npm run compile` after any `src/` edit.
- Tests live in `src/__tests__/*.test.ts` (vitest).
- Every export is a compatibility commitment: add it to `src/index.ts`, and to the README `## API` in the same change.

## Pointers

- Public API, defaults and errors: `README.md` `## API` (source: `src/index.ts`).
- `CONTRIBUTING.md`, `RELEASING.md`, `.changes/README.md`: contribution and release mechanics.
- Fleet boundaries and catalog entry: `packages-meta`; code standards: `agent_brain/knowledge/shared-package-standards.md`.
- Personal workflow standards load from `~/proj/CLAUDE.md`; this file does not restate them.
