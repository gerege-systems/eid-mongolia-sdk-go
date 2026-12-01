### Security — ValidatePDF revocation scope, OCSP responders, TSA revocation, object-stream work (validate corpus v16)

The four gaps the 2026-11-27 reviews left out of the v14/v15 hardening, fixed fail-closed in the reference validator.
29 new conformance cases in `pades/testdata/validate` (`manifest.version` 16, README «v16») with a "what a port
must do" line each; all 80 earlier reports and inputs are unchanged.

- **CRL scope** (`pades/internal/validate/revocation.go` `CRLScopeOf`, `CRLRevokedIn`): a CRL counted for any
  certificate of its issuer without checking that it covers it. Now RFC 5280 §6.3.3 for our PKI: issuer `cRLSign`,
  Issuing Distribution Point (`onlyContainsUserCerts`/`onlyContainsCACerts`/`onlyContainsAttributeCerts`,
  distributionPoint name vs the certificate's CDP, indirect CRLs refused), reasons-limited distribution points, unknown
  critical CRL / entry extensions → CRL unusable; delta CRLs and `onlySomeReasons` are revocation-only evidence. The live
  national CRLs (AKI + CRL Number, non-critical Invalidity Date entries) and eID's CRLs are accepted unchanged.
- **Delegated OCSP responders** (`OCSPResponderOK`): a delegated responder must be issued by the certificate's issuer,
  carry `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`, and be valid at producedAt (DSS, online, LTV, `Complete`).
  Requiring nocheck is stricter than RFC 6960; without other evidence the result is `revocation_unavailable`.
- **TSA revocation** (`validate.go` `tsaRevocation`, `BenignTSARevocation`): the timestamp signer's certificate was
  never checked. It is now checked like the signer's (online OCSP/CRL → DSS, at genTime) with the revocation reason: a
  TSA certificate revoked after genTime as affiliationChanged / superseded / cessationOfOperation (a retired TSA) keeps
  the timestamp; revocation at/before genTime or for any other reason (keyCompromise, unspecified, none) makes it
  untrusted (`timestamp_invalid`); undetermined → `revocation_unavailable`.
- **Object-stream work** (`nesting.go`, `objstm.go`, `extract.go`): the v14 bound counted one lookup per member, but
  extraction re-resolved a member for every reference to it, and the bound mis-modelled literal-heavy data and
  `/Extends` chains. Extraction now reads every object through `pdfwork.Cache` (one lookup per member); the pre-check
  adds Σ pairs² ≤ 2^25 and Σ (decoded bytes to reach each member + 32 × compressed bytes) ≤ 2^33 to the unchanged
  Σ pairs × max(decoded, compressed) ≤ 2^30; `/Type /ObjStm` streams with `/Extends` → `PDF_INVALID`. A single object
  stream may hold at most 5 792 members (was ~9 070). Worst shapes at the bounds on GitHub's ubuntu runner: see the PR.
  Known limit: a 1 500-page tagged document chunked by 200 (150k elements) is still `PDF_INVALID`; the pass bound and
  `pdfwork.MaxStm` (1.5 GiB) can rise only once `github.com/gerege-systems/pdf` decodes an object stream once and
  indexes its members.
- **OCSP `unknown`** (`validatepdf.go`): an online `unknown` answer replaced good DSS evidence with
  `revocation_unavailable` (now also for the TSA). It is treated as no answer — next URL, CDP CRL, then DSS.
- **Header-id check** (`objstm_ids.go`): a work-budget overrun was swallowed as "accepted"; it is now `PDF_INVALID`.
- Checked (CI only, no local runs): `go vet`, `go test -race ./...` — `TestCRLScopeOf`, `TestCRLRevokedIn`,
  `TestOCSPResponderOK`, `TestValidatePDFTSARevocation`, `TestValidatePDFTSAKeptSignerRevocation`,
  `TestCertStatusAddRevocation`, `TestValidatePDFOnlineTSARevocation`, `TestValidatePDFOnlineOCSPUnknownFallsBack`,
  `TestObjStmWorkBoundary`, `TestExtractLookupsCached` (time assertions without `-race`), `TestCheckObjStmIDsBudgetFailsClosed`,
  `TestObjStmWorkRealisticLarge` (known limit), `TestValidateGolden` v16 — staticcheck, govulncheck, fuzz.
