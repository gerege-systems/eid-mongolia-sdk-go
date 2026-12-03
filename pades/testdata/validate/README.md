# ValidatePDF conformance (pades-validate/1, corpus v17)

Нэг багцыг **Go `pades.ValidatePDF`**, **TS `validatePdf`** (`@gerege-systems/eid-mongolia-sdk/validate`) ба CA-ийн
`validate.ValidatePDF` (`/v3/validate/pdf`) ажиллуулж **ижил JSON тайлан** гаргана. Үнэний эх сурвалж = энэ хавтас
(TS SDK `scripts/sync-pades-golden.mjs`-ээр бэхэлсэн commit-оос хуулна).

> **ЗӨВХӨН ТЕСТИЙН PKI** (`../golden/pki`, `pki/citizen-qc.pem`) — бодит гинжид итгэгдэхгүй. `pki/*.key.pem` нь тестийн
> хувийн түлхүүр (зөвхөн Go `-update`-д; native SDK-ууд хуулахгүй). PII байхгүй (TESTOV GOLDEN / TESTOV QUALIFIED).

- `manifest.json` — `time` (шалгах цаг), `roots` / `issuers` (testdata-аас харьцангуй PEM), `cases[]`:
  `input` (testdata-аас харьцангуй PDF), `offline`, `nationalRoots` (true — `roots` хоосон: SDK-д шигтгэсэн бодит
  Mongolian National Root CA, тестийн гинж итгэмжлэгдэхгүй), `http` (онлайн OCSP/CRL-ийн хариу: түлхүүр
  `METHOD URL hex(sha256(body))[:16]` → `http/<файл>`; жагсаалтад байхгүй хүсэлт → HTTP 404), `expect` — тайлан эсвэл
  `{"error": "<код>"}` (`PDF_NO_SIGNATURE`, `PDF_INVALID`, `PDF_ENCRYPTED`, `PDF_TOO_MANY_SIGNATURES`, `PDF_TOO_LARGE`).
- Тохиолдлууд: зөв (B-LT, objstm, linearized, desktop), олон revision, харагдах гарын үсэг (APPEARANCE_SPEC),
  өөрчлөгдсөн байт (`tampered`), гарын үсгийн дараах өөрчлөлт (`modified-after-signing`), итгэмжлэгдээгүй root,
  утасны (qcStatements → QUALIFIED, `key_medium` phone) ба токены (qcStatements-гүй → ADVANCED) гэрчилгээ, онлайн
  OCSP good / revoked / revoked_after_signing, CRL revoked, хариугүй → DSS, CA-ийн хуучин stamp, гарын үсэггүй, PDF биш, шифрлэгдсэн (`input/encrypted-*.pdf` — pyHanko-оор тестийн
  PKI-гаар зурсан RC4-128 / AES-128 / AES-256 хоосон хэрэглэгчийн нууц үгтэй ба RC4-128 нууц үгтэй; бүгд
  `PDF_ENCRYPTED`, `-update` дахин бичихгүй).
- **v4** (`pades-golden-v4`, бүгд `offline`, оролт = `golden/output/quartz-pdf13.pdf`-ийн гарын үсгийн revision + өөр DSS
  revision: иргэний OCSP ба 04-ийн CRL-ийг сольсон/хассан, бусад нотолгоо хэвээр; T = 2026-10-14T04:00:00Z, TSA = T+1с,
  шалгах цаг = T+30с; `issuers`-д тестийн өөр eID олгогч `pki/05.pem` нэмэгдсэн). Дүрэм — Go `validate.FreshAt`,
  `OCSPCertIDMatches`, `CRLFor` (README §7.2 «Цуцлалтын нотолгооны дүрэм»):

  | case | DSS-ийн иргэний нотолгоо | indication · problems · revocation |
  |---|---|---|
  | `dss-ocsp-stale` | good, thisUpdate T−400 хоног, nextUpdate-гүй | indeterminate · revocation_unavailable · unknown |
  | `dss-ocsp-expired` | good, T−2ц…T−1ц | indeterminate · revocation_unavailable · unknown |
  | `dss-ocsp-future` | good, thisUpdate T+2ц | indeterminate · revocation_unavailable · unknown |
  | `dss-ocsp-other-serial` | good, serial 9999 | indeterminate · revocation_unavailable · unknown |
  | `dss-ocsp-other-issuer` | good, иргэний serial, CertID = 03-ийн нэр/түлхүүр (04 зурсан) | indeterminate · revocation_unavailable · unknown |
  | `dss-ocsp-revoked` | revoked T−1ц + цэвэр 04 CRL | invalid · revoked · revoked (T−1ц) |
  | `dss-ocsp-revoked-after-signing` | revoked T+3с | valid · revoked_after_signing · revoked (T+3с) |
  | `dss-crl-revoked` | good OCSP + иргэнийг агуулсан 04 CRL (T−2ц) | invalid · revoked · revoked (T−2ц) |
  | `dss-crl-wrong-issuer` | 05-ийн цэвэр CRL л | indeterminate · revocation_unavailable · unknown |
  | `dss-crl-only` | цэвэр 04 CRL л | valid · — · good |
  | `dss-no-revocation` | алга | indeterminate · revocation_unavailable · unknown |
  | `deep-nesting` | — (Catalog-д 300 түвшний массив) | `{"error":"PDF_INVALID"}` |
  | `deep-nesting-objstm` | — (FlateDecode ObjStm-д 300 түвшин, xref stream) | `{"error":"PDF_INVALID"}` |

  `ltv`, `signature_level` нь `expect`-д (нотолгоо хасагдсан бол иргэн `ltv.missing`-д, түвшин `-T`). v3-ийн бүх
  тохиолдол хэвээр. `-update` нь байгаа оролт/`http/` файлыг дахин бичихгүй болсон (шинээр үүсгэхийн тулд устгана).
- **v12** (APPEARANCE_SPEC.md §6, seal stamp; all earlier cases unchanged): `seal-visible`, `seal-visible-en`,
  `seal-after-two-citizens` (golden/output seal cases — every signature valid, earlier ones `extended_by_signatures_only`,
  `visible_later_signature`); negative `seal-stamp-citizen-cert` (a citizen certificate whose second revision draws the
  seal stamp) and `citizen-stamp-seal-cert` (an e-Seal certificate drawing the citizen stamp) — both on
  `golden/output/quartz-pdf13.pdf`, second signature B-B (no timestamp/DSS); the first signature is
  `modified_after_signing`. Inputs written by `-update` (Go `vMismatchedStamp`, test-only — Prepare never emits them).
- **v13** (APPEARANCE_SPEC.md §6.5 seal stamp with QR, §6.3; all earlier cases unchanged): positive (golden/output) —
  `seal-qr-visible`, `seal-qr-visible-en`, `seal-qr-rotated90`, `citizen-then-seal-qr`, `seal-qr-then-citizen`,
  `seal-qr-then-seal-qr`, `sealv12-then-citizen` (two stamps with different docIds — not tampering). Negative (second
  signature B-B on `golden/output/quartz-pdf13.pdf`, 340, 36, 220 × 64 pt on page 1; the first signature is
  `modified_after_signing`): `seal-qr-citizen-cert` (citizen certificate + QR seal stamp), `seal-qr-with-role` (e-Seal
  certificate with a CMS claimedRole, QR seal stamp drawn with the role line), `seal-qr-wrong-rev` (marker rev 3),
  `seal-qr-docid-vs-page` (marker docId ≠ verify-page docId), `seal-v12-with-marker` (marker + QR-less seal content +
  `EMC`), `seal-qr-height-44pt` (220 × 44 pt, 0.97 pt QR modules), `seal-marker-not-at-start` (marker after the first
  line of a QR-less seal stream), `seal-qr-flate` (QR seal stream FlateDecode-compressed, `/Filter /FlateDecode`),
  `seal-qr-marker-crlf` (`BDC\r\n`), `seal-qr-rev-02` (rev `02`), `seal-qr-uuid-uppercase` (on
  `golden/output/quartz-pdf13-nopage.pdf`, no verify page). Passing controls from the same generator, each negative
  differing in one field: `seal-qr-control` (QR seal stamp, e-Seal certificate, rev 2, page docId) and
  `seal-qr-control-nopage` (same on the no-verify-page base). Inputs written by `-update` (Go `vStampRev` with the
  test-only `core.VisibleTamper` hooks `SealRole`, `NoMinModule`, `Body`).
- **v14** (`manifest.version` = 14; hardening after the .NET/Java port reviews; all 67 earlier cases unchanged, every new
  case offline, inputs written once by `-update` — Go `hardeningVInputs`). Each row: what the input is, and **what a port
  must do** to produce the expected report.

  | case | input | what a port must do |
  |---|---|---|
  | `shadow-stream-dss` | `golden/input/quartz-pdf13.pdf` + R0 (page 1 `/Contents [3 0 R 19 0 R]`, object 19 a content stream whose `/Length` runs past the signed revision) + citizen B-B + DSS-only revision whose `/Certs` stream data holds `endstream endobj` exactly where 19's `/Length` ends | in the revision classifier, every in-use object whose xref entry is unchanged from the signed base must parse completely inside the base bytes (its object stream too); otherwise `modified_after_signing` (was `valid`) |
  | `shadow-control` | same pipeline, object 19 complete inside R0 | stays `valid`, `extended_by_signatures_only` |
  | `later-sig-integrity-failed` | `golden/output/quartz-pdf13.pdf` + citizen B-B second signature with a correct visible stamp but a corrupted RSA signature | only signatures that pass integrity count as later signatures (`known`); the step becomes DSS-only and is rejected → first signature `modified_after_signing` (was `valid` + `visible_later_signature`) |
  | `later-stamp-name-mismatch` | same base + B-B signature by `validate/pki/citizen-qc.pem` (QUALIFIED TESTOV) whose `/Name` and stamp say `GOLDEN TESTOV` | **changed in v15:** the stamp's `/Name` is NOT compared with the certificate's display name → both signatures `valid`; first `extended_by_signatures_only`, `visible_later_signature`; second `signer_name` `QUALIFIED TESTOV`, `claimed_name` `GOLDEN TESTOV` (v14 expected `modified_after_signing`) |
  | `later-stamp-name-control` | same, `/Name` = `QUALIFIED TESTOV` | both signatures `valid`; first `extended_by_signatures_only`, `visible_later_signature` |
  | `doc-signer-attested` | `golden/input/quartz-pdf13.pdf` + B-B by `validate/pki/doc-signer.pem` (EKU documentSigning, issued by 04), `/Name` `GOLDEN TESTOV` | `signer_name_source` `platform_attested` (unchanged rule) |
  | `doc-signer-modified` | `doc-signer-attested` + an `/Info` revision | `platform_attested` only when `covers_whole_document` or `extended_by_signatures_only` → `certificate` with `modified_after_signing` |
  | `weak-sig-alg-sha1-rsa` | `golden/output/quartz-pdf13.pdf` with the SignerInfo `signatureAlgorithm` OID patched to `sha1WithRSAEncryption` (outside ByteRange; integrity still holds) | a SHA-1/MD5 SignerInfo signature algorithm (1.2.840.113549.1.1.2/.4/.5, 1.2.840.10040.4.3, 1.2.840.10045.4.1, 1.3.14.3.2.29) is `weak_algorithm` exactly like a weak digest → `invalid` |
  | `xref-stream-w-zero` | xref stream `/W [0 0 0] /Index [0 1000000000]` | structure pre-check: row width 0 (and the 2^21 entry cap) → `PDF_INVALID` quickly; a reader must never loop per row with a zero width |
  | `xref-stream-zero-rows` | `/W [1 0 0] /Index [0 67108864]`, 64 MiB of zeros (FlateDecode) | entries > 2^21 and the 32 MiB structural inflate budget → `PDF_INVALID` |
  | `xref-prev-chain-129` | 129 classic xref sections chained by `/Prev`, no signature | > 128 xref sections (trailer dicts + `/Type /XRef` dicts counted by the pre-check) → `PDF_INVALID` (was `PDF_NO_SIGNATURE`) |
  | `objstm-many-members` | one FlateDecode ObjStm with 200 000 members, all in the xref stream | Σ (header pairs read × decompressed length) > 1 GiB → `PDF_INVALID`; a reader must index an object stream's header once (Go's external reader re-inflates per member — the pre-check guards it) |
  | `cms-33-certs` | `golden/input/quartz-pdf13.pdf` + citizen B-B whose CMS carries 33 certificates | > 32 certificates in a CMS → `malformed_signature` (also: RSA modulus > 8192 bits, exponent > 2^32−1, serial > 160 bits) |

  Pre-check rules (Go `CheckStructure`, TS `checkStructure` — ports replicate them so reports stay identical): sections =
  dictionaries after the `trailer` keyword + top-level dictionaries with `/Type /XRef` (> 128 → reject); for an xref stream
  dictionary with ≥ 3 integer `/W` entries: each 0…8 and the sum > 0; integer `/Index` pairs: start ≥ 0, count ≥ 0,
  start + count ≤ 2^21; total rows (Index counts, or `/Size` without `/Index`) ≤ 2^21; xref stream with > 1 filter →
  reject, a FlateDecode xref stream's inflated size is charged to the 32 MiB budget shared with object streams; object
  stream work = pairs read in its header (first token not EOF) × decompressed length (uncompressed: min(rest of file,
  direct `/Length`)), summed ≤ 1 GiB.
- **v15** (`manifest.version` = 15; no new case, no input changed; only the expected report of `later-stamp-name-mismatch`
  changed, all other 79 reports byte-identical to v14). **What a port must do:** the own-signer visible stamp's `/Name` is
  NOT compared with the signing certificate's display name — a later signature that passes integrity and whose widget and
  appearance match the PAdES writer for its own `/Name` is a signature-only extension whatever that name is (the
  `/Name` length limit and every other stamp check stay). Why: the released eID Windows desktop client writes the
  signer's Cyrillic portal name into `/Name` while the certificate name is Latin, integrators may pass a custom
  `signerName`, so legitimate countersigned documents were reported `modified_after_signing`; and an untrusted signer
  controls its own certificate name anyway, so the comparison added little. `signer_name` still comes from the
  certificate; `claimed_name` carries `/Name`. The other half of v14 rule B stays: only later signatures that pass
  integrity count (`later-sig-integrity-failed` unchanged).
- **v16** (`manifest.version` = 16; the four gaps left out of v14 — CRL scope, delegated OCSP responders, TSA
  revocation, object-stream work; every earlier report and input unchanged, every new case offline). Revocation cases use
  the v4 method: `golden/output/quartz-pdf13.pdf`'s signature revision + a rebuilt DSS revision (T = 2026-10-14T04:00:00Z,
  TSA genTime T+1s, check time T+30s); CRLs below are signed by the test 04, thisUpdate T−1h, nextUpdate T+30d.
  **Regenerating:** inputs are written by the Go generator `v16Inputs` (`pades/validate_v16_test.go`) — delete the
  `validate/input/<case>.pdf` files to rebuild, then `go test ./pades -run 'TestValidateGolden$' -update` (existing
  inputs are never rewritten; expected reports are always recomputed). Keys, responder certificates and OCSP producedAt
  are generated afresh, so a rebuild is not byte-identical, but every report must be.

  | case | input | what a port must do |
  |---|---|---|
  | `dss-crl-idp-user-certs` | citizen OCSP and every 04 CRL removed; 04 CRL with a critical IDP (distributionPoint = the citizen's CDP URI, `onlyContainsUserCerts`) | IDP scope matches → `valid`, revocation `good` |
  | `dss-crl-noncritical-ext` | same, CRL with an unknown **non-critical** extension | ignored → `valid` |
  | `dss-crl-national-shape` | CRL shaped like the live national `MNICA-2022.crl` / `MNRCA-2021.crl`: only AKI + CRL Number, no IDP, two entries (other serials) with a non-critical Invalidity Date | complete → `valid` |
  | `dss-crl-idp-ca-certs` | IDP `onlyContainsCACerts` | citizen is not a CA → CRL does not cover it → `indeterminate` · `revocation_unavailable` |
  | `dss-crl-idp-other-dp` | IDP distributionPoint `http://crl.pki.test/04-part2.crl` (not in the citizen's CDP) | not covered → `indeterminate` |
  | `dss-crl-idp-some-reasons` | IDP with the citizen's CDP + `onlySomeReasons` | partial CRL: revocation evidence only, never `good` → `indeterminate` |
  | `dss-crl-idp-indirect` | IDP `indirectCRL` | indirect CRLs not supported → not covered → `indeterminate` |
  | `dss-crl-delta` | clean CRL with a critical Delta CRL Indicator | delta = partial → `indeterminate` |
  | `dss-crl-delta-revoked` | clean complete 04 CRL + delta CRL listing the citizen (keyCompromise, T−2h) | a listed entry of a partial CRL (reason ≠ removeFromCRL) is revocation → `invalid` · `revoked`; `ltv.complete` stays `true` and the level `-LT` because the clean complete CRL is LTV evidence — the same as the frozen v4 `dss-ocsp-revoked` / `dss-crl-revoked` (LTV is informational, revocation decides the indication) |
  | `dss-crl-unknown-critical` | CRL with an unknown **critical** extension | CRL unusable (RFC 5280 §5.2) → `indeterminate` |
  | `dss-ocsp-delegated` | citizen OCSP signed by a responder issued by 04: `id-kp-OCSPSigning`, `id-pkix-ocsp-nocheck`, valid 2026-01-01…2030-01-01; 04 CRLs removed | delegated responder accepted → `valid` |
  | `dss-ocsp-delegated-nocheck` | same responder without `id-pkix-ocsp-nocheck` | not used (stricter than RFC 6960, see rules) → `indeterminate` |
  | `dss-ocsp-delegated-no-eku` | without `id-kp-OCSPSigning` | not used → `indeterminate` |
  | `dss-ocsp-delegated-expired` | responder valid 2026-01-01…2026-06-01 (before the response's producedAt) | the responder must be valid at producedAt → `indeterminate` |
  | `dss-ocsp-delegated-other-ca` | responder (EKU + nocheck) issued by `validate/pki/05.pem` | must be issued by the certificate's issuer → `indeterminate` |
  | `dss-tsa-revoked` | TSA OCSP replaced by `revoked` keyCompromise (T−1h); 04 CRLs removed; citizen evidence intact | revoked before genTime → timestamp not trusted (`trusted: false`, no `signing_time`), `timestamp_invalid`; the signature is evaluated at the check time → `indeterminate`, level B |
  | `dss-tsa-revoked-after-signing` | TSA `revoked` keyCompromise at T+3s (after genTime) | key compromise → timestamp not trusted, as above |
  | `dss-tsa-revoked-after-signing-affiliation` | TSA `revoked` affiliationChanged (3) at T+3s | retired TSA, revoked after genTime → timestamp kept: `valid`, `-LT` (the revoked-after-genTime response counts as the TSA's LTV evidence) |
  | `dss-tsa-revoked-after-signing-superseded` | superseded (4) at T+3s | same → `valid` |
  | `dss-tsa-revoked-after-signing-cessation` | cessationOfOperation (5) at T+3s | same → `valid` |
  | `dss-tsa-revoked-before-cessation` | cessationOfOperation (5) at T (before genTime) | revoked at/before genTime → timestamp not trusted → `indeterminate` |
  | `dss-tsa-no-revocation` | TSA OCSP and 04 CRLs removed | TSA status undetermined → `revocation_unavailable` (timestamp still trusted) → `indeterminate` |
  | `dss-tsa-crl-only` | TSA OCSP removed, clean 04 CRL kept | TSA `good` via CRL → `valid` |
  | `dss-ocsp-stream-predictor` | citizen OCSP and 04 CRLs removed; one fresh `good` citizen OCSP in the DSS revision (core.AppendDSS layout, so the revision rules accept it) whose stream is `/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >>` (PNG Up rows of one byte) | a DSS stream with a predictor, or whose `/Filter` / `/DecodeParms` holds an indirect reference, or whose `/Length` / `/Filter` / `/DecodeParms` points into an object stream, is not read (absent evidence) → `indeterminate` · `revocation_unavailable` only; a port that decodes the stream reports `valid` / `good` |
  | `stream-predictor-columns-over-cap` | `golden/output/quartz-pdf13.pdf` + an incremental revision with one image XObject whose dictionary has `/DecodeParms << /Predictor 12 /Columns 2097152 >>` (tiny data) | the structure pre-check, for EVERY stream or dictionary: a `/DecodeParms` `/Columns` (in a dictionary or an array of dictionaries) must be a direct integer in 1…2^20 (xref streams 1…64), and `/Predictor`, `/Columns` and `/DecodeParms` array elements must not be references → `PDF_INVALID` |
  | `stream-predictor-columns-at-cap` | the same with `/Columns 1048576` (2^20) | accepted by the structure check → report (the appended revision makes the signature `modified_after_signing`) |
  | `dss-tsa-merge-ocsp-unspecified-crl-cessation` | TSA OCSP `revoked` T+3s with no reason + 04 CRL listing the TSA at T+3s with cessationOfOperation | merged evidence keeps the compromise-type (unspecified) reason → timestamp not trusted → `indeterminate` |
  | `dss-tsa-merge-ocsp-cessation-crl-unspecified` | the reverse: OCSP cessationOfOperation + CRL entry without reasonCode | same → `indeterminate` |
  | `online-ocsp-unknown` | `golden/output/quartz-pdf13.pdf`, online; the citizen's AIA OCSP answers `unknown` (`http/`), CDP CRL 404 | `unknown` is no answer: next source (CRL, then the document's DSS) → `valid` |
  | `objstm-chunked-large` | tagged PDF (550 pages, 55 000 `/StructElem` P elements, structure tree, parent tree) with every dictionary in FlateDecode object streams of 200 members, xref stream; B-B citizen signature | Σ pairs × length at ~95 % of 2^30, the other two bounds hold → parsed, signature report (the largest chunked shape the pass bound admits) |
  | `objstm-work-over-bound` | one FlateDecode ObjStm, 1 300 members all at the end of 6 720 000 bytes of data (blank gap), 512 KiB comment padding | Σ pairs × max(n, c) > 2^30 and decode work > 2^33 → `PDF_INVALID` |
  | `objstm-pair-reads-over-bound` | `objstm-many-members` shape with 5 793 members | Σ pairs² = 5793² > 2^25 → `PDF_INVALID` (5 792 is accepted) |

  Rules (Go `validate.CRLScopeOf`, `CRLRevokedIn`, `OCSPResponderOK`, `BenignTSARevocation`, `Validator.tsaRevocation`;
  `nesting.go` `chargeObjStm`; `objstm.go`):
  - **CRL scope** (RFC 5280 §6.3.3): out of scope unless crl.issuer = cert.issuer = issuer.subject, AKI = issuer SKI
    (when both present), issuer signature, issuer KeyUsage (when present) has `cRLSign`. CRL extensions: AKI, CRL Number,
    Freshest CRL, AIA known; Delta CRL Indicator → partial; IDP: `indirectCRL` or `onlyContainsAttributeCerts` → out;
    `onlyContainsUserCerts` + CA cert (basicConstraints cA) → out; `onlyContainsCACerts` + non-CA → out; a
    distributionPoint name must match a DistributionPoint of the certificate's CDP that has no cRLIssuer (fullName: any
    GeneralName byte-equal; nameRelativeToCRLIssuer: whole DistributionPointName byte-equal), no CDP → out; if the only
    matching DPs carry `reasons` → partial (§6.3.3 d); an IDP without a DP name, or no IDP, while every cRLIssuer-less DP
    of the certificate carries `reasons` → partial; `onlySomeReasons` → partial; unparsable IDP → out; any other critical
    extension → out. Entry extensions: reasonCode, invalidityDate known; certificateIssuer or any other critical → out.
    Complete → `revoked` if listed, else `good` when fresh; partial → `revoked` if listed with a reason other than
    removeFromCRL (8), never `good`. Same rule for DSS, online CDP CRLs, LTV coverage and the `Complete` collector.
  - **Delegated OCSP responder** (RFC 6960 §4.2.2.2): a response with no embedded certificate, or embedding the issuer
    (byte-equal or same subject + SPKI), is the issuer's. Otherwise the embedded certificate must have issuer = the
    certificate's issuer subject and be signed by it, carry `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`
    (1.3.6.1.5.5.7.48.1.5), and producedAt must lie within its notBefore…notAfter; else the response is ignored (DSS,
    online, LTV, `Complete`). Requiring nocheck is deliberately stricter than RFC 6960 §4.2.2.2.1 (which lets a client
    check the responder's own revocation instead): eID's responders carry it; for any other issuer (e.g. a third-party
    TSA) the response is simply not evidence — with nothing else the result is `revocation_unavailable`, never an error.
    Online, an unusable or missing OCSP answer falls through to the CDP CRL and then to the DSS in the same order and
    with the same timeouts as for the signer.
  - **TSA revocation**: after the timestamp is trusted (chain, EKU, validity at genTime), the TSA certificate's status
    comes from the same source as the signer's (online OCSP/CRL → DSS), evaluated at genTime, for any issuer in the
    trusted chain (not only 04/05). Online, an OCSP `unknown` answer is treated as no answer (next URL, then the CDP CRL,
    then the DSS) for the signer, CA and TSA certificates alike; `revoked` from any source still wins. Revocation
    evidence carries a reason (OCSP revocationReason / CRL reasonCode; absent
    → unspecified (0)); several revoked pieces of evidence merge to the earliest time and to a compromise-type reason if
    any has one. The timestamp **stays trusted** when the TSA certificate was revoked strictly after genTime with reason
    affiliationChanged (3), superseded (4) or cessationOfOperation (5) — a retired TSA (RFC 3161 §4, ETSI EN 319 102-1);
    such a response/CRL entry also counts as the TSA's LTV evidence. Revocation at or before genTime, or with any other
    reason (keyCompromise, cACompromise, unspecified, none), → timestamp not trusted (`timestamp_invalid`,
    `trusted: false`, check time = now). Undetermined → `revocation_unavailable` appended once after the signer's
    revocation problem. When the timestamp is kept, the signer's revocation is judged against genTime as before
    (`revoked_after_signing` vs `revoked`).
  - **Object-stream work** (replaces the single v14 «Σ pairs × length ≤ 1 GiB»), per FlateDecode or uncompressed object
    stream: pairs = header pairs read (as in v14); n = decompressed length (uncompressed: min(rest of file, direct
    `/Length`)); posSum = Σ over the pairs of min(First + offset, n) for offsets ≥ 0 (bytes the reader decodes to reach
    each member); c = compressed length = min(direct `/Length`, rest of file) for FlateDecode, 0 for uncompressed. Reject
    when Σ pairs² > 2^25 (header tokenisation) **or** Σ (posSum + 32 × ⌊posSum / n⌋ × c) > 2^33 (decoding; the weight
    makes literal-heavy data, which decodes ~15× slower per byte than long matches, cost what it costs) **or**
    Σ pairs × max(n, c) > 2^30 (one pass of the pre-v0.1.5 Go reader, which re-inflated a container per member;
    unchanged from v14 so that reports stay identical). Extraction resolves every object through a per-reader cache, so a pass is one lookup per member — the
    work these bounds count — however many references point at a member (ports: never re-resolve a member per
    reference). A 1 500-page tagged document chunked by 200 (150 000 elements, Σ pairs × length 2.78·10^9) is still
    rejected — a known limit until the Go reader decodes an object stream once and indexes its members.
    Measured on the Go reader on GitHub's ubuntu runner (2026-12-01, no race): see the numbers in `nesting.go`. An
    xref-referenced `/Type /ObjStm` stream carrying `/Extends` → `PDF_INVALID` (the reader re-scans the whole chain on
    every lookup).
- **v17** (`manifest.version` = 17; references the PDF reader resolves inside itself, predictor and cross-reference
  parameters, many references to one member; every earlier report and input unchanged; every new case offline and
  unsigned). Inputs are deterministic (no keys, no time), written by the Go generator `v17Inputs`
  (`pades/validate_v17_test.go`; `-update` writes a missing file). Object streams below are `/Type /ObjStm`, the xref
  stream is `/W [1 4 2]` FlateDecode unless stated.

  | case | input | what a port must do |
  |---|---|---|
  | `objstm-length-self` | ObjStm 3 (uncompressed) `/Length 4 0 R`, object 4 = member 0 of 3; the Catalog's `/Pages` = member 1 of 3 | a container whose dictionary references (at any depth) an object stored in an object stream → `PDF_INVALID` (v16 rule; the reader would resolve the container to read the container) |
  | `objstm-filter-self` | ObjStm 3 `/Filter 4 0 R`, 4 = member 0 of 3 (`/FlateDecode`) | same → `PDF_INVALID` |
  | `objstm-decodeparms-self` | ObjStm 3 `/Filter /FlateDecode /DecodeParms 4 0 R`, 4 = member 0 of 3 (`<< /Predictor 1 >>`) | same → `PDF_INVALID` |
  | `objstm-container-in-itself` | the xref lists object 3 — the ObjStm itself — as member 0 of stream 3 | a container that is itself an object-stream member → `PDF_INVALID` |
  | `objstm-mutual-length` | ObjStm 3 `/Length 6 0 R` (member of 5), ObjStm 5 `/Length 4 0 R` (member of 3) | → `PDF_INVALID` (no reader may follow the cycle) |
  | `xref-predictor-truncated` | xref stream `/DecodeParms << /Predictor 12 /Columns 7 >>` (PNG Up rows), the inflated data 11 bytes short (the last row and 3 bytes of the one before) | a cross-reference stream with fewer complete predictor rows than its `/Index` / `/Size` entries is unreadable → `PDF_INVALID` (never: missing rows read as free entries) |
  | `xref-predictor-bad-tag` | the same rows, the second row's PNG filter type 5 | a row filter type other than 2 (Up) is unreadable → `PDF_INVALID` |
  | `stream-columns-zero-bomb` | page image XObject `/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 0 >>` over 64 MiB of zeros (~64 KiB compressed) | v16 pre-check rule: `/Columns` must be 1…2^20 for any stream → `PDF_INVALID` (a predictor with 0 columns consumes input and produces nothing) |
  | `xref-w-zero-small` | xref stream `/W [0 0 0] /Index [0 3]` | `/W` sum 0 → `PDF_INVALID` whatever the row count |
  | `xref-index-total-over` | `/W [1 4 2] /Index [0 1048576 0 1048576 0 1]` | every pair within 2^21, total rows 2^21 + 1 > 2^21 → `PDF_INVALID` |
  | `xref-object-2-23` | `/W [1 4 2] /Index [0 3 8388608 1]` | object number 2^23 (start > 2^21) → `PDF_INVALID` |
  | `objstm-many-refs-one-member` | FlateDecode ObjStm 3: member 4 = a 4 MiB string, member 7 = `/Pages`; 20 000 dictionaries (all in `/AcroForm /Fields`) whose `/FT /A /Subtype /Contents` all reference 4 | parsed (one pass, one lookup per member — never one per reference), no signature → `PDF_NO_SIGNATURE` |

  Go: the PDF reader (gerege-systems/pdf v0.1.5) guards reference cycles and bounds predictor parameters itself, and
  the SDK's work limit is the reader's own budget (`pdf.Budget`: 64 MiB parsed/read, 1.5 GiB decoded per operation)
  — the cases above are decided by the pre-check or the reader before any budget is reached.
- CA-д `session_id`, `doc_id`, `on_behalf_of_*`, `stamp_lookup` (бүртгэлээс), `key_medium` (бүртгэлээс) нэмэгдэж болно;
  харьцуулахдаа эдгээрийг хасна. `certificate_level` нь SDK-д (CA-д нэмэх санал).

Шинэчлэх: `go test ./pades -run ValidateGolden -update` (expect бүхэлдээ дахин бичигдэнэ; байгаа оролт ба `http/` хэвээр —
шинээр үүсгэхийн тулд файлыг устгана).
