# x401 conformance map

Maps the spec's RFC 2119 normative statements to where this library enforces them, or records why
they are out of scope. The goal is to make "did we miss a MUST?" answerable.

- **Source of truth:** `spec/spec.md` at the ref in `spec/SPEC_SOURCE.json` (currently x401
  **0.2.0**, proof/x401 `main`).
- **Drift detection:** `spec/normative-ledger.json` snapshots every normative statement. After
  `node scripts/sync-spec-fixtures.ts`, run `node scripts/extract-normative.ts` to see what was
  added or removed since the ledger. Triage new statements here, then run
  `node scripts/extract-normative.ts --update`.
- **Scope of this library:** it produces, encodes, decodes, and structurally validates the x401 wire
  objects. It does not verify credentials, validate result bindings, sign or compose the OpenID4VP
  request, perform the Credential Manager call, or make HTTP transport decisions. Those statements
  are marked out of scope with the responsible layer.

## In scope: enforced or produced by this library

| Spec requirement                                                                                                                                                                                                      | Where                                                                                                                                                                                     |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scheme` MUST be `"x401"` (payload, error, token)                                                                                                                                                                     | `validate.ts` `parseX401Payload` / `parseX401ErrorObject` / `parseX401TokenObject`; builders in `verifier.ts`/`agent.ts` set the constant. Tests: `x401.test.ts`, `spec-fixtures.test.ts` |
| `version` REQUIRED                                                                                                                                                                                                    | `validate.ts` (all three parsers); `X401_VERSION` constant                                                                                                                                |
| `credential_requirements` REQUIRED; `digital.requests` a non-empty array; each `protocol` is `openid4vp-v1-signed` or `openid4vp-v1-unsigned`; each `data` an object                                                  | `validate.ts` `parseX401Payload`, `verifier.ts` `buildPayload`. Tests: `spec-schema.test.ts`, `x401.test.ts`                                                                              |
| `oauth` OPTIONAL; when present, `oauth.token_endpoint` REQUIRED. The Verifier decides whether to include it (it MUST include it when it offers token exchange and omit it otherwise) | `validate.ts` `parseX401Payload`; `verifier.ts` `buildPayload` emits `oauth` only when given. Tests: `spec-schema.test.ts`, `x401.test.ts` |
| An `openid4vp-v1-signed` entry MUST carry `data.request` (Appendix C) | `validate.ts` `parseX401Payload`, run by `verifier.ts` `buildPayload`. Tests: `spec-schema.test.ts`, `x401.test.ts` |
| Payload encoded value MUST be base64url UTF-8 JSON (RFC 4648 section 5, no padding); decoded value MUST be a single JSON object                                                                                       | `encoding.ts` (`@owf/identity-common` base64url)                                                                                                                                          |
| MUST NOT combine multiple objects in one proof header through commas or lists; comma value MUST be treated as invalid                                                                                                 | `encoding.ts` `decodeProofHeader` comma guard. Test: `x401.test.ts`                                                                                                                       |
| Result Artifact MUST contain exactly one of `credential_result` or `credential_result_uri`                                                                                                                            | `validate.ts` `parseResultArtifact`. Tests: `x401.test.ts`, `spec-fixtures.test.ts`                                                                                                       |
| `credential_result` is the `{ protocol, data }` Credential Manager result: `protocol` is `openid4vp-v1-signed` or `openid4vp-v1-unsigned`, `data` an object (Appendix D) | `validate.ts` `parseResultArtifact`; `agent.ts` `buildResultArtifact`. Tests: `spec-schema.test.ts`, `x401.test.ts` |
| `credential_result_uri` MUST be an `https` URL; `expires_at` a string (the RFC 3339 format is not checked) | `validate.ts` `parseResultArtifact`. Test: `x401.test.ts` |
| The Agent MUST supply a unique `credential_result_uri` for each result | `agent.ts` `buildResultArtifactReference` takes the URL from the caller (documented on the option); uniqueness and hosting are the Agent application's job |
| Token Object `token_type` MUST be `"Bearer"`; `access_token` REQUIRED                                                                                                                                                 | `validate.ts` `parseX401TokenObject`; `agent.ts` `buildTokenObject`                                                                                                                       |
| Error Object `error` REQUIRED; `error_uri` an `https` URL (Appendix E) | `validate.ts` `parseX401ErrorObject` checks `error`; `verifier.ts` `buildErrorObject` rejects a non-https `error_uri` (decoders accept it, to read any rejection). Tests: `spec-schema.test.ts`, `x401.test.ts` |
| A deployment-defined `PROOF-RESULT` object MUST NOT carry an `error` member; a recipient MUST treat an object with `error` as an x401 Error Object | `verifier.ts` `encodeDeploymentResult` rejects `error`; `agent.ts` `decodeProofResult` (`validate.ts` `parseX401ProofResult`). Tests: `spec-schema.test.ts`, `x401.test.ts` |
| Token exchange response: `issued_token_type` REQUIRED | `agent.ts` `parseTokenExchangeResponse`; `TokenExchangeResponse` type. Test: `x401.test.ts` |
| Token-exchange fixed params (`grant_type`, `subject_token_type`, Bearer) MUST NOT be repeated in the payload                                                                                                          | not present in the payload type; set only on the form by `agent.ts` `buildTokenExchangeForm`; verified by `verifier.ts` `parseTokenExchange`. Test: `x401.test.ts`                        |
| Embedded `<data>`: tag `data`, `value="application/json;x401=proof-required"`, `hidden`, single JSON object that is a valid payload and MUST include a `$schema` member = `https://x401.proof.com/spec/0.2.0/schemas/request.json` | `verifier.ts` `embedHtmlData`; `agent.ts` `detectProofRequirement` plus `parseX401Payload`. The agent also accepts the legacy `https://x401.id/spec/schemas/request.json` from older Verifiers, and decodes HTML entities before `JSON.parse` to read their entity-escaped output. A conforming text has no `&`, so this changes nothing for it. `embedHtmlData` always writes the current URL. Test: `x401.test.ts` (embedded round-trip, missing `$schema` rejection, legacy `$schema`) |
| Embedded JSON text MUST NOT contain `<` or `&`; the serializer writes `\u003c` and `\u0026` | `verifier.ts` `embedHtmlData`. Test: `x401.test.ts` |
| Embedded object subject to the same structural validation as a header payload                                                                                                                                         | `agent.ts` `detectProofRequirement` runs `parseX401Payload`. Test: `x401.test.ts`                                                                                                         |
| Agent MUST NOT modify any entry in `credential_requirements`                                                                                                                                                          | `agent.ts` `getCredentialRequestOptions` returns it unmodified; library never mutates it                                                                                                  |
| A relaying intermediary MUST add a `return_uri` member (an `https` URL) to the forwarded payload; the Verifier never sets it                                                                                          | `agent.ts` `addReturnUri` (https-validated); `buildPayload` never emits it; `validate.ts` `parseX401Payload` enforces https. Tests: `x401.test.ts`                                        |

## Out of scope: responsibility of another layer

These normative statements are real but fall outside an encode, decode, and validate library.

- **Remote handler processing** (matching `credential_requirements.digital.requests[]` against held
  credentials, satisfying `dcql_query` including `credential_sets` and `claim_sets`, holder
  selection, producing the credential result, posting it to `return_uri`): the remote wallet or
  handler. This SDK only adds and validates the `return_uri` member; it does not act as a handler.
- **Verifier proof validation and crypto** (result binding as OpenID4VP specifies for the request
  mode and transport, nonce freshness and replay, issuer trust enforcement, `trusted_authorities`):
  the verifier application. This library does not verify credential results or sign requests.
- **Dereferencing a `credential_result_uri`** (fetch only `https`, no redirects, refuse loopback,
  private and link-local hosts, bound size and time, reject reused, expired or unreachable
  references): the verifier application, for example `x401-workers`. This library does not fetch.
- **Hosting a by-reference result** (unique, unguessable, single-use URL; stop serving after
  `expires_at`): the Agent, the relaying intermediary or the remote fulfillment surface.
- **Response encryption** (`response_mode: dc_api.jwt`, the Verifier's encryption key as
  OpenID4VP specifies): the Verifier composes it, the Credential Manager or remote handler produces
  the JWE. `credential_result.data` stays opaque here.
- **Credential verification** (issuer trust, status, revocation, claim satisfaction):
  `@proof.com/proof-vc-common`. `vp_token` and `credential_result.data` are opaque here.
- **Agent runtime and transport** (obtaining a credential result through
  `navigator.credentials.get`, relaying, remote fulfillment, retrying the route): the Agent
  application.
- **OpenID4VP request composition and signing** (the JAR, `client_id`, `expected_origins`, `nonce`,
  `dcql_query`, `exp`): the Verifier; carried opaque in `data`.
- **HTTP semantics** (status-code independence, a `WWW-Authenticate` challenge on `401`, `402`
  payment separation, `Cache-Control`/`Vary`, CORS exposure): the HTTP server or deployment.
- **Verification Token issuance, scope, binding, holder identity**, and **Agent binding**: the
  verifier or deployment. The token endpoint sets `scope` when it differs from the requested scope.

## Schema coverage

`spec/fixtures/` holds the three schemas the spec publishes: Appendix C (`request.schema.json`,
`PROOF-REQUEST`), Appendix D (`response.schema.json`, `PROOF-RESPONSE`) and Appendix E
(`result.schema.json`, `PROOF-RESULT`). `spec-schema.test.ts` validates the spec examples and the
builder output against each. The parsers stay lenient on members that the schemas reject through
`additionalProperties: false`, so an extra member from a newer peer does not break a decode.
