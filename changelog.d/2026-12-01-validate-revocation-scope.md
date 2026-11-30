### Security — ValidatePDF revocation scope, OCSP responders, TSA revocation (validate corpus v16)

The four gaps the 2026-11-27 reviews left out of the v14/v15 hardening, fixed fail-closed in the reference validator.
21 new offline conformance cases in `pades/testdata/validate` (`manifest.version` 16, README «v16») with a "what a port
must do" line each; every earlier report is unchanged.

- **CRL scope** (`pades/internal/validate/revocation.go` `CRLScopeOf`, `CRLRevokedIn`): a CRL counted for any
  certificate of its issuer without checking that it covers it. Now RFC 5280 §6.3.3 for our PKI: issuer `cRLSign`,
  Issuing Distribution Point (`onlyContainsUserCerts`/`onlyContainsCACerts` vs the certificate type, distributionPoint
  name vs the certificate's CDP, indirect CRLs refused), unknown critical CRL / entry extensions → CRL unusable; delta
  CRLs and `onlySomeReasons` are revocation-only evidence (never `good`). Same rule for DSS, online CDP CRLs, LTV coverage
  and the `Complete` DSS collector.
- **Delegated OCSP responders** (`OCSPResponderOK`): DSS responses only checked the responder's EKU. A delegated
  responder must now be issued by the certificate's issuer, carry `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`, and be
  valid at the response's producedAt (DSS, online, LTV, `Complete`). The production «eID OCSP Responder» meets all of it.
- **TSA revocation** (`validate.go` `tsaRevocation`): the timestamp signer's certificate was never checked for
  revocation. It is now checked like the signer's (online OCSP/CRL → DSS, at genTime): revoked → timestamp not trusted
  (`timestamp_invalid`); undetermined → `revocation_unavailable`.
- **Object-stream work bound** (`nesting.go`): Σ (header pairs × inflated length) was capped at 1 GiB, which rejected
  legitimate tagged documents whose object streams are chunked by 200 (iText) once they held ~70k objects. Replaced by
  two bounds measured on the reader in CI: Σ pairs × length ≤ 200 × 32 MiB (inflate work; worst shape ~3 s) and
  Σ pairs² ≤ 2^26 (header tokenisation; worst shape, one stream of 8 192 members, ~10 s — 22 497 members took 61 s).
  Documents with ≤ 200 members per object stream pass up to 335k members; a realistic 1 500-page tagged document
  (150k elements) validates in ~10 s.
- Behaviour visible to integrators: documents whose DSS/online revocation evidence relies on out-of-scope CRLs or on a
  delegated responder without nocheck, or whose TSA certificate has no revocation evidence, are now `indeterminate`
  (`revocation_unavailable`); a revoked TSA makes the timestamp untrusted. Documents produced by eID clients (TSA
  evidence in the DSS) are unaffected.
- Checked (CI only, no local runs): `go vet`, `go test -race ./...` — new `TestCRLScopeOf`, `TestCRLRevokedIn`,
  `TestOCSPResponderOK`, `TestValidatePDFTSARevocation`, `TestObjStmWorkBoundary` (both bounds; reader timings without
  `-race`), `TestObjStmWorkRealisticLarge` (1 500-page tagged document built in the test; end-to-end without `-race`),
  `TestValidateGolden` v16 — staticcheck, govulncheck, fuzz. Corpus v16 was generated with `-update` in a temporary CI
  job; all 80 earlier reports and inputs are byte-identical.
