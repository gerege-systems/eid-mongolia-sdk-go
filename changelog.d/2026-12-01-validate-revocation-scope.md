### Security — ValidatePDF revocation scope, OCSP responders, TSA revocation, object-stream work (validate corpus v16)

The four gaps the 2026-11-27 reviews left out of the v14/v15 hardening, fixed fail-closed in the reference validator.
26 new offline conformance cases in `pades/testdata/validate` (`manifest.version` 16, README «v16») with a "what a port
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
- **Object-stream work** (`nesting.go`, `objstm.go`): the single «header pairs × length ≤ 1 GiB» rejected legitimate
  tagged documents chunked by 200 (iText) above ~70k objects, while its cost model missed literal-heavy data and
  `/Extends` chains. Now Σ pairs² ≤ 2^25, Σ (decoded bytes to reach each member + 32 × compressed bytes) ≤ 2^33 and
  Σ pairs × max(decoded, compressed length) ≤ 3 GiB, calibrated on GitHub's ubuntu runner: worst shapes at the bounds
  3.5–5.2 s, the realistic 1 500-page tagged document (150k elements) validates in ~10 s. `/Type /ObjStm` streams with
  `/Extends` → `PDF_INVALID`. A single object stream may hold at most 5 792 members (was ~9 070). The per-operation
  work budget `pdfwork.MaxStm` follows the pass bound: 1.5 GiB → 4.5 GiB (1.5 × 3 GiB), so everything CheckStructure
  accepts still fits one Prepare.
- Checked (CI only, no local runs): `go vet`, `go test -race ./...` — `TestCRLScopeOf`, `TestCRLRevokedIn`,
  `TestOCSPResponderOK`, `TestValidatePDFTSARevocation`, `TestValidatePDFTSAKeptSignerRevocation`,
  `TestCertStatusAddRevocation`, `TestValidatePDFOnlineTSARevocation`, `TestObjStmWorkBoundary` (time assertions without
  `-race`), `TestObjStmWorkRealisticLarge`, `TestValidateGolden` v16 — staticcheck, govulncheck, fuzz.
