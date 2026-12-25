# Changelog

## v0.36.2 — 2026-12-26

### pades: сканнерын PDF-ийн `/DecodeParms [null 7 0 R]` хэлбэрийг хүлээн авна

- **Өмнө:** `/DecodeParms` массивын аль ч элемент лавлагаа байвал баримтыг `PDF_INVALID` гэж татгалздаг байв. Зарим сканнер
  (Xerox) зургийн толинд `/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 7 0 R]` гэж бичдэг.
- **Одоо:** `/Filter` массивын ижил индекст зургийн кодек (`DCTDecode`, `JBIG2Decode`, `CCITTFaxDecode`, `JPXDecode`) шууд
  нэрээр байвал зөвшөөрнө. `FlateDecode`-ийн элемент, `/Filter` байхгүй эсвэл лавлагаатай, `/Predictor` `/Columns`-ийн
  лавлагаа, xref/object stream хэвээр татгалзагдана. API өөрчлөгдөөгүй.
- **Яагаад:** стандартад зөвшөөрөгдсөн хэлбэр; уншигч эдгээр кодекийг задалдаггүй тул predictor-ийн буфер хуваарилагдахгүй.
- **Хаана:** `pades/internal/validate/nesting.go`, `pades/PRECHECKS.md` 2b.
- **Шалгасан:** `TestCheckStructureImageParmsRef` (23 тохиолдол, 4 SDK-д ижил жагсаалт), CI.

## v0.36.1 — 2026-12-10

Patch release: documentation only — the CA holds an unregistered QR seal's docId/revIndex reservation against others for 24 hours (registration right stays 7 days). No API change.

### seal: `SealForDocument` / `CodeDocIDReserved` — QR тамганы нөөц 24 цаг (7 хоног биш)

- **Өмнө:** `SealForDocument` ба `CodeDocIDReserved`-ийн тайлбар бүртгэгдээгүй docId/revIndex нөөц бусдыг 7 хоног хаана гэж бичсэн байв.
- **Одоо:** нөөц бусдыг 24 цаг (DOC_ID_CONFLICT / DOC_ID_RESERVED) хаана; бүртгэх эрх 7 хоног хэвээр, 24 цагаас хойш
  бүртгэвэл байрлалаа алдсан байж болно. Зөвхөн бичвэр — API, кодын үйлдэл өөрчлөгдөөгүй.
- **Яагаад:** CA 2026-12-10-нд `SealReserveWindow`-ыг 24 цаг болгосон (`SealRegisterWindow` 7 хоног хэвээр;
  ca-eidmongolia-mn `docs/PADES_CLIENT_SIDE.md` §4.3/§4.5).
- **Хаана:** `sealregister.go`.
- **Шалгасан:** `gofmt -l` цэвэр; test/vet — GitHub CI (локал ажиллуулаагүй).

## v0.36.0 — 2026-12-10

Minor release: batch seal — one request seals 1–100 digests (`POST /seal/{orgEtsi}/batch`, ca-eidmongolia-mn PR #167). Additive; no breaking change.

### seal: `SealBatch` — нэг хүсэлтээр 1…100 digest тамгалах

- **Өмнө:** digest бүрд `Seal` (POST /seal/{orgEtsi}) тусдаа дуудна — олон баримтад олон хүсэлт.
- **Одоо:** `Seal.SealBatch(ctx, org, []SealBatchItem)` → `POST /seal/{orgEtsi}/batch` (CA PR #167, discovery `endpoints.seal.seal_batch`).
  `Signatures[i]` нь `items[i]`-ийн гарын үсэг, гэрчилгээ нэг удаа; гарын үсэг бүрийг хариуны гэрчилгээгээр шалгаж, e-Seal
  профайлыг тулгана. Item бүр `Seal`/`SealForDocument`-тэй ижил дүрмээр (hash, digest урт, docId/revIndex) клиент талд шалгагдана;
  0 эсвэл >100 item сүлжээнд гарахгүй. Нэмэлт: `SealBatchMax`, `CodeSealBatchTimeout` (503 SEAL_BATCH_TIMEOUT).
- **Яагаад:** олон баримтыг нэг дор тамгалахад хүсэлтийн тоо ба хоцролтыг бууруулах (RP-д минутад 300 digest хэвээр).
- **Хаана:** `seal_batch.go`, `routes.go` (`routeSealBatch`), `seal_batch_test.go`, `contract_test.go` (`TestContractSealBatch`),
  README.md / README.en.md / README.zh-CN.md (§Seal).
- **Шалгасан:** локалд ажиллуулаагүй; mock HTTP unit тест (дараалал, шалгалт, 400/403/409/429/503, клиент талын хязгаар) ба
  live discovery-ийн contract тест — GitHub CI.

## v0.35.0 — 2026-12-08

Minor release (breaking in 0.x): `Client.Share` / `ShareInfo` and the share types are removed — the CA removed
`POST /share` on 2026-12-08.

### Removed: `c.Share` / `c.ShareInfo` — гарын үсэгтэй файлыг имэйлээр

- **Өмнө:** `(*Client).Share` (`POST /share`), `(*Client).ShareInfo` (discovery-ийн `share` блок), `ShareRequest`, `ShareResult`,
  `ShareInfo`, `*ShareError`, `ShareErrorCodes`, `Code{FileEmpty,…,ValidatorBusy}`, `ShareReason*`, `ShareRecipient*`,
  `DefaultShareTimeout`.
- **Одоо:** бүгд хасагдсан (breaking, 0.x minor). CA `POST /share`-ийг 2026-12-08-нд бүрэн устгасан (ca-eidmongolia-mn PR #152) —
  дуудвал 404. README §3.8-д тэмдэглэл үлдсэн.
- **Яагаад:** хэрэглэгчийн шийдвэр 2026-12-08 («байлгахгүй, шууд хас»).
- **Хаана:** `share.go`, `share_test.go` (устсан), `routes.go` (`routeShare`), `contract_test.go` (`TestContractShare`),
  `client.go`, README ×3.
- **Шалгасан:** CI (локал test/build ажиллуулаагүй).

## v0.34.0 — 2026-12-08

Minor release: hybrid-reference PDFs (`/XRefStm`, Word) validate under the CA's rules (`docs/specs/hybrid-xref.md`
R1–R9) and the signer (Prepare/Seal) refuses every file whose xref the validator rejects. The PDF parser is
github.com/gerege-systems/pdf v0.1.6.

### validate: hybrid-reference PDF (`/XRefStm`) дэмжлэг

- **Өмнө:** classic trailer-т `/XRefStm` бүхий (Word г.м.) PDF-ийг `pades/internal/validate` бүхэлд нь `errPDFSyntax`-аар
  татгалздаг байсан — mobile signer ийм файлд гарын үсэг зурдаг тул «зурсан, дараа нь хүчингүй».
- **Одоо:** CA validator-ийн reference хэрэгжүүлэлтийн 1:1 port (ca-eidmongolia-mn PR #133 `365324d1`,
  `docs/specs/hybrid-xref.md` R1–R8): гарын үсгийн мужийн доторх hybrid хэсгийг ISO 32000-1 §7.5.8.4-ийн дагуу
  нийлүүлнэ (хүснэгт эхэлж, байхгүй дугаарыг stream-ээс; бодит Word-ийн хэлбэр нээгдэнэ). Татгалзана: хүснэгт ба stream-д ижил дугаар өөр мөрөөр;
  `/XRefStm` файлын гадна, xref stream биш, давхцсан (зай алгассан эхлэлээр); stream-ийн толинд xref-ээс өөр түлхүүр
  эсвэл хүснэгтийнхээс өөр `/Prev`; эцсийн `/Size`-аас давсан ашиглагдаж буй дугаар эсвэл ObjStm container; xref stream
  мөрийн үе > 65535, container/дараалал ≥ 2^23; stream-ийн free мөр хуучин объект нуух. Гарын үсгийн дараах хэсэгт
  `/XRefStm` аль ч профайлд өөрчлөлт. Hybrid-аас үл хамаарах R7/R8: `startxref` сүүлийн 1024 байтад, `%%EOF`-ийн ард
  зөвхөн зай, аль ч хэсгийн `/Encrypt`, объект 0, `1 N` subsection, ObjStm агуулагчийн үе 0, xref stream-ийн шууд `/Length`,
  бүхэл `/Size`, гарын үсгийн дараах шахсан Catalog (prod).
- **Яагаад:** Office-ийн hybrid файлууд хүчинтэй боловч shadow (уншигч бүр өөр объект харах) нээхгүй байх; CA
  validator-тэй ижил дүн.
- **Хаана:** `pades/internal/validate/pdfobj.go` (`hybrid`, `xrefStream`, `openView`), `revisions.go` (`structure`),
  `hybrid_xref_test.go`, `revisions_test.go`, `pades/revocation_test.go` (`structureRejects`: 22), `testdata/hybrid-xref/` (CA-ийн 01–30 fixture, README, gen.py байт-ижлээр).
- **Шалгасан:** PR-ийн CI (`test`, `lint`, `fuzz`, `changelog`); локалд зөвхөн `gofmt -l` ба fixture-ийн `cmp`.
### pades: signer нь validator-ийн татгалзах xref-тэй PDF-д гарын үсэг зурахгүй (`gerege-systems/pdf` v0.1.6, `StrictXref`)

- **Өмнө:** `pdfwork.Open` нь `gerege-systems/pdf` v0.1.5-аар `/XRefStm`-ийг уншдаггүй (hybrid файлын объектын хагас
  харагдац) бөгөөд validator-ийн татгалзах xref-тэй (`docs/specs/hybrid-xref.md` R1–R8) файлыг нээж, Prepare гарын үсэг зурдаг байв.
- **Одоо:** `gerege-systems/pdf` v0.1.6; signer-ийн суурь уншигч (`core.openIncrementalB` → шинэ `pdfwork.OpenStrict`,
  `StrictXref: true`) validator-ийн xref дүрмээр татгалзах файлыг нээхгүй (Prepare/Seal `PDF_INVALID`), hybrid файл validator-тэй
  ижил объектын хүснэгтээр уншигдана; xref шалгалт өөрийн шинэ budget-тэй тусдаа уншигчаар (үйлдлийн budget-ийн тооцоо хэвээр). Validator-ийн уншилт
  (`pdfwork.Open`) strict биш хэвээр — татгалзалтыг өөрийн `openView` шийднэ (CA-тай ижил: `%%EOF`-ийн ард нэмсэн байт =
  modified_after_signing). Сангийн анхдагч унтраалттай хэвээр.
- **Яагаад:** signer-ийн зурж чадах бүхэн validator-т хүчинтэй; validator-ийн татгалзахыг signer татгалзана (TS/.NET/Java SDK-тэй ижил).
- **Хаана:** `go.mod`/`go.sum`, `pades/internal/pdfwork/pdfwork.go` (`OpenStrict`), `pades/internal/core/incremental.go`, `work.go`, `pades/internal/validate/extract.go` (`ExtractBroad`, зөвхөн тест),
  `pades/hybrid_xref_sign_test.go` (fixture 01-ийг SDK signer-ээр зурж own ба broad профайлд valid; README-ийн reject мөр бүрт
  Prepare татгалзана), `testdata/hybrid-xref/` (CA `3d9a73a1`-аас fixture 31 — R9 predictor, README, gen.py байт-ижлээр).
- **Шалгасан:** PR-ийн CI (`test`, `lint`, `fuzz`, `changelog`); локалд зөвхөн `gofmt`.

## v0.33.1 — 2026-12-04

Patch release: `Session.WaitForResult` retries a cut long-poll (CA HA), hardening of the PDF parser and of the SDK's
PDF work limit; no API change. Documents produced by the CA
and the eID clients validate, prepare and seal as before. The PDF parser is github.com/gerege-systems/pdf v0.1.5 (object
streams decoded once per reader, reference cycles and predictor/xref parameters rejected instead of crashing), and the
per-operation work limit is now the parser's own budget (`pdf.Budget`: 64 MiB read, 1.5 GiB decoded — the old values).
The validate conformance corpus is now version 17 (`pades/testdata/validate`, 124 cases; all earlier cases unchanged).

### Fixed — `Session.WaitForResult` survives a cut long-poll (CA HA)

- **What:** when a `GET /session/{id}` long-poll fails with a `*NetworkError` (connection cut, timeout) or an HTTP 5xx
  `*APIError` (502/503/504 especially), `WaitForResult` now polls again after an exponential backoff with jitter —
  d = min(5 s, 0.5 s·2^(n−1)) for the n-th consecutive failure, waiting a random [d/2, d] — instead of returning the error
  at once. The retries stay inside the wait's deadline (`MaxWait` / `ExpiresAt` + grace / discovery `sessionTtl`): when
  the next wait would reach it, the last error is returned. ctx cancellation ends the wait at once. 4xx (404 session not
  found, 400, 401, 403) and every other error are returned without a retry; a COMPLETE result returns as before.
  `QR.Result` waits through `WaitForResult` and gets the same behaviour. `Poll` (one call) is unchanged. No API change.
- **Why:** the CA runs two app instances behind the proxy since 2026-12-03; when the instance behind a connection changes,
  the long-poll is cut and the RP saw a hard error in the middle of a session the citizen was still answering.
- **Where:** `session.go` (`WaitForResult`, `retryablePollError`, `pollBackoff`), `session_retry_test.go`.
- **Verified (CI):** `TestWaitForResult_RetryCutConnection`, `_Retry503`, `_404NotRetried`, `_RetryDeadline`,
  `_RetryCancel`, `TestPollBackoff`. The TS, .NET and Java SDKs get the same rule.

### Security — PDF parser `github.com/gerege-systems/pdf` v0.1.4 → v0.1.5

- **What:** the parser now decodes each object stream once per reader (a kept copy with a member index, results
  identical to v0.1.4), turns reference cycles inside one lookup (an object-stream container whose `/Length`,
  `/Filter` or `/DecodeParms` points into itself) into a parse error instead of a fatal stack overflow, and rejects
  out-of-range PNG-predictor parameters (`/Columns` > 2^20, `/Colors`, `/BitsPerComponent`) and cross-reference
  sizes before allocating. Member lookups that were quadratic in the members of a stream are now linear.
  `pdfwork`'s external meter is unchanged in this release (it now charges less on documents that look up many
  members of one stream, because the library no longer re-reads them); moving it onto the library's own budget
  (`pdf.NewReaderOptions`, `pdf.Budget`) is a follow-up.
- **Why:** the 2026-12-01 validator review traced most bypasses to these library weaknesses.
- **Where:** `go.mod`, `go.sum`; library changes in gerege-systems/pdf PR #1 (`549ff63`, tag `v0.1.5`).
- **Verified (CI):** this repository's suite on v0.1.5 (also run by the library's equivalence job at `571b39d`,
  where `ValidatePDF`'s Extract output for 412 PDFs × 2 profiles and the parser's object graph, decoded streams and
  page text for 411 PDFs were byte-identical to v0.1.4); validate corpus v16 unchanged, all 112 cases as expected.
### Docs — no reference to the CA's `/v3/validate/pdf`

- **What:** READMEs (mn, en, zh-CN) and the godoc of `pades.ValidatePDF`, `pades.Report`, the `KeyMedium*` constants and
  `CodePDFNoSignature` no longer point RPs to the CA's `POST /v3/validate/pdf`; `ValidatePDF` is described on its own.
- **Why:** the CA removed the public endpoint on 2026-12-03.
- **Scope:** docs/comments only — no code, API or version change.
- **Checked:** diff review, `gofmt -l`, `git grep validate/pdf` (remaining: internal/test notes, APPEARANCE_SPEC
  compatibility history, CHANGELOG).
### Security — PDF work limit moved onto the parser's own budget (`pdf.Budget`)

- **What:** `pades/internal/pdfwork` no longer meters the PDF library from outside (an `io.ReaderAt` that charged
  64-byte reads and re-measured every object-stream lookup through reflection). Every reader is opened with
  `pdf.NewReaderOptions` and the operation's `*pdf.Budget` (`MaxRead` 64 MiB, `MaxDecoded` 1.5 GiB — the old
  `MaxPlain` / `MaxStm` values) and keeps up to 48 MiB of decoded object streams (`MaxObjStmCache`; every document
  `CheckStructure` accepts fits, so each object stream is decoded once and member lookups are linear).
  - Read = bytes the parser consumes (file and decoded object streams) + raw stream bytes; Decoded = output of every
    stream filter (now also content, form, DSS and stamp streams, not only object streams) + 32 bytes per xref entry.
  - The library returns the limit from stream reads as an error instead of panicking: every SDK stream read re-panics
    it (`pdfwork.CheckRead`), `Rethrow` and `CheckStructure`'s recover (`graphRecovered`) treat `*pdf.BudgetError`
    like the old `*pdfwork.LimitError`, and `Extract` fails (`PDF_INVALID`) when the budget was exceeded anywhere.
  - Unchanged: `CheckStructure`'s bounds (corpus reports are identical), the per-reader object `Cache`, `StreamGuard`'s
    rules (which DSS / stamp streams are read), the limits' values, the verify-page scan limit.
  - Edges that move: work is now linear, so a document `CheckStructure` accepts whose Prepare/SuggestPlacement page
    walks over large object streams passed the old 1.5 GiB object-stream charge (pages × decoded stream) now succeeds;
    `StreamGuard`'s 4 KiB bound on a padded indirect `/Length` object is measured in exact bytes instead of 64-byte
    reads (a few dozen bytes of difference, hostile shapes only); a 1-byte object is charged its parse, not 64 bytes —
    the contract workflow measures re-resolving one until the read limit.
- **Why:** the external meter only approximated the library's work (it charged an object-stream lookup the whole
  decoded container even after v0.1.5 stopped re-inflating it, and needed reflection on unexported fields); the
  library now counts what it really does.
- **Where:** `pades/internal/pdfwork/pdfwork.go`; callers in `pades/{suggest,prepare,verify}.go`,
  `pades/internal/core/{occupancy,dss}.go`, `pades/internal/validate/{extract,objstm_ids,nesting}.go`; tests that
  asserted the old meter's numbers now assert the library's (each with its reason in the test comment).
- **Verified (CI):** the full suite (corpus v16, 112 cases, unchanged reports), the contract workflow's measurements
  (legitimate large documents under ¼ of both limits; hostile loops end on the limit, timings in the log).
### Tests — validate conformance corpus v17 (124 cases)

- **What:** 12 new unsigned, offline cases in `pades/testdata/validate` (`manifest.version` 17; every earlier input and
  report unchanged): object-stream containers whose `/Length`, `/Filter` or `/DecodeParms` points into themselves, a
  container listed inside itself, two containers whose `/Length` points into each other, a cross-reference stream whose
  PNG predictor data is cut short or has a bad row tag, `/Columns 0` on a zlib bomb, xref streams with `/W [0 0 0]`, a
  row total of 2^21 + 1 and object number 2^23 — all `PDF_INVALID` —, and 20 000 dictionaries referencing one 4 MiB
  member (`PDF_NO_SIGNATURE`). Inputs are deterministic, generated by `v17Inputs` (`pades/validate_v17_test.go`).
  `TestExtractWorkLinear` asserts that Extract's work (the library budget's read / decoded counts) is linear in the
  members of an object stream and in the references to one member.
- **Why:** pins the PDF reader hardening of gerege-systems/pdf v0.1.5 and the move onto its budget across the Go, TS,
  Java, .NET SDKs and the CA (eID Task №13).
- **Where:** `pades/testdata/validate/{manifest.json,README.md,input/*.pdf}`, `pades/validate_v17_test.go`,
  `pades/validate_golden_test.go`, `pades/internal/validate/objstm_linear_test.go`.
- **Verified (CI):** `TestValidateGolden` (124 cases), the linear-work test.

## v0.33.0 — 2026-12-01

Minor release: stricter PDF signature validation and PDF structure checks; no API change. Documents produced by the CA
and the eID clients validate as before. Some other documents are now rejected with `PDF_INVALID`, or reported
differently, as listed below. The validate conformance corpus is now version 16 (`pades/testdata/validate`, 112 cases;
all earlier cases unchanged).

### Changed verdicts (`ValidatePDF`, `Complete`'s self-check)

- **CRL scope:** a CRL counts only when it covers the certificate (RFC 5280 §6.3.3).
  - The issuer must have `cRLSign`.
  - Issuing Distribution Point: user-only, CA-only and attribute-only scopes are respected; a distributionPoint name
    must match the certificate's CRL distribution points; indirect CRLs are not used.
  - A CRL or entry with an unknown critical extension is not used.
  - Delta CRLs, `onlySomeReasons`, and distribution points limited to some reasons can show `revoked`, never `good`.
- **Delegated OCSP responders:** a response signed by a delegated responder counts only when that responder is issued by
  the certificate's issuer, carries `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`, and is valid at the response's
  producedAt. Otherwise the response is ignored, and the result may be `revocation_unavailable`.
- **TSA revocation:** the timestamp authority's certificate is now checked like the signer's, at the timestamp time.
  - Revoked after the timestamp with reason affiliationChanged, superseded or cessationOfOperation: the timestamp stays
    valid.
  - Revoked at or before the timestamp, or with any other reason or none: the timestamp is not trusted
    (`timestamp_invalid`).
  - Status unknown: `revocation_unavailable`.
- **OCSP `unknown`:** an online OCSP answer `unknown` is treated as no answer. The CRL and then the document's DSS are
  used, for the signer, CA and TSA certificates alike.
- **DSS streams the PDF reader cannot read safely are skipped:** a DSS entry is treated as absent evidence (the result
  may be `revocation_unavailable` or LTV incomplete) when its stream dictionary:
  - has `/Length`, `/Filter` or `/DecodeParms` pointing into an object stream;
  - has `/Filter` or `/DecodeParms` holding an indirect reference;
  - uses a decode predictor;
  - or has an indirect `/Length` object larger than 4 KiB.

  This is stricter than ISO 32000 allows, and deliberately so. The same rule makes `Prepare` refuse such a seal stamp
  stream, as it already refused an unreadable one.

### Newly rejected documents (`PDF_INVALID`; `Prepare`, `SealPDF`, `SuggestPlacement`, `Complete`, `ValidatePDF`)

- **Object streams:**
  - the sum of (header pairs)² over all object streams above 2^25 (one object stream may hold at most 5 792 members;
    before, about 9 070);
  - decode work above 2^33 (bytes decoded to reach each member, plus 32 × compressed bytes);
  - the existing pass bound, Σ pairs × length ≤ 2^30, is unchanged;
  - a `/Type /ObjStm` stream referenced by the xref that has `/Extends`.
- **Predictor parameters:** a `/DecodeParms` `/Columns` that is not a direct integer in 1…2^20 (1…64 for xref streams),
  or a reference in `/Predictor`, `/Columns` or a `/DecodeParms` array element, in any stream. Before, a value such as
  10^11 could exhaust memory and end the process.

### Known limit

A single very large document is rejected until the PDF library decodes each object stream once and indexes its members.
This applies to a tagged document whose more than about 55 000 elements are in object streams of 200 members, as
written by some PDF libraries. Such a document now gets `PDF_INVALID`.

### Other SDKs

The TypeScript, .NET and Java SDKs and the native clients have not adopted these rules yet. For documents affected by
the changes above, their verdicts may differ from this SDK's until their next releases, which will follow
corpus v16.

### For CA operators

Retire a time-stamping authority certificate with reason superseded (4) or cessationOfOperation (5), or let it expire.
Revoking it with keyCompromise, unspecified or no reason makes every timestamp it ever issued untrusted.

## v0.32.2 — 2026-12-01

Patch release: PDF hardening; no API change. Well-formed PDFs and documents produced by the CA behave as before;
documents malformed in the ways below are now rejected with `PDF_INVALID`. Golden vectors unchanged.

### Security

- **Bounded work per operation (`Prepare`, `SealPDF`, `SuggestPlacement`, `Complete`'s DSS revision, `ValidatePDF`):**
  the node bound of v0.32.1 limited the page-tree walk but not the work behind it — the underlying PDF reader re-parses
  an object on every access through a reference and re-inflates an object stream on every member lookup, so a
  malformed page tree or object stream could still keep one call busy for hours. Every PDF read of one SDK operation is
  now charged to one work budget: 64 MiB of plain reads, and 1.5 GiB for object-stream member lookups (each lookup is
  charged its container's whole decoded length); past either → `PDF_INVALID`. Objects that the page walk, page
  geometry, the content and signature scans touch repeatedly are resolved once per reader. Measured on the CI runner
  with inputs built to reach the limits: 6.8 s (plain reads) and 14.7 s (object-stream lookups) for one operation
  before it is refused; the largest documents the structure check accepts still sign (full visible `Prepare` in
  4.9 s / 6.6 s, about 56 % of the object-stream budget).
- **Page-tree node bound:** one walk enters at most 1 + 33 × 65 537 = 2 162 722 nodes (was 2^18) — every legal tree up
  to the page limit fits, whatever its fan-out; one more → `PDF_INVALID`.
- **Direct page-tree kids:** a `/Kids` element that is a direct `/Page` or `/Pages` dictionary instead of an indirect
  reference (ISO 32000-1 §7.7.3.2) → `PDF_INVALID`.
- **Object-stream header vs xref disagreement:** different readers could take different header entries for the same
  object. The structure check now rejects a header id that is negative, ≥ 2^21 or not an int64, a duplicated id, and
  an xref entry whose header pair is missing or carries another object number.
- **Verify-page scan:** at most 131 072 `/Annots` entries per operation; one more → `PDF_INVALID`.

## v0.32.1 — 2026-12-01

Patch release: two hardening fixes; no API change. Inputs produced by the CA and well-formed PDFs behave as before.

### Security

- **«My QR» strict JSON (`VerifyQRPresentation`):** the presentation JWS is now read with the same JSON rules as the
  Swift / Kotlin / Java / .NET / TypeScript SDKs, so the same signed bytes get the same decision everywhere:
  - an unpaired UTF-16 surrogate escape is never accepted (encoding/json silently turned it into U+FFFD) — in a string
    that is read, the code of that place (`fields` / `data` / `source` → `QR_DATA_INVALID`, claim →
    `QR_CLAIMS_INVALID`, header → `QR_HEADER_INVALID`); in an unknown claim → `QR_JWS_MALFORMED` after the claim checks;
  - at most 64 nested arrays / objects in the header and the payload, the outer object included (was 10000);
  - `data.fields` keys follow the CA's key rule: U+FFFD (literal or escaped) is rejected.
  Presentations composed by the CA still verify (`TestQRVectors`, `TestQRVectorsFile`). Tests: `qr_strict_test.go`.
- **Bounded `/Pages` tree walk (`Prepare`, `SealPDF`, `SuggestPlacement`):** the page-tree walk had depth and page
  limits but no bound on the number of nodes, so a malformed tree that references its own nodes could make these calls
  run practically forever. One shared walker now enters at most 2^18 nodes per walk (one more → `PDF_INVALID`) and stops
  as soon as the page limit or the requested page is reached. Every tree within the bound gives the same result as
  before (nodes are not deduplicated); `ValidatePDF` is unchanged; golden vectors unchanged. Tests:
  `pades/internal/core/pagetree_test.go`.

## v0.32.0 — 2026-11-27

### Security

- **ValidatePDF shadow attack fixed:** an object of the signed revision whose stream ran past the signed bytes and was
  completed by a later revision kept the signature `valid`; it is now `modified_after_signing`.
- **Later-signature trust:** only later signatures that pass integrity count as signature-only extensions — a forged
  later revision with a visible stamp no longer keeps earlier signatures `valid` (validate corpus v15). `platform_attested` is never reported together with
  `modified_after_signing`; SHA-1/MD5 SignerInfo signature algorithms are `weak_algorithm`.
- **Reader DoS limits** in ValidatePDF, Prepare and SealPDF (no signature needed to trigger them) — see «New limits».
- **Validator / My QR / OCSP hardening** (corpus `rp-conformance/2`): weak RSA citizen keys rejected; duplicate
  SERIALNUMBER/CN rejected; the issuer allowlist is bound to the issuer actually found in the trust pool (a leaf under
  an SKI-less CA could name the allowed CA in its own AKI); fail-closed chains (CA nameConstraints, unknown critical
  extensions); the OCSP issuer must have issued the leaf and the response CertID must match it; empty, `.` or `..`
  RP-API path parameters are refused before any request.
- **eidlogin:** `__Host-` login cookie, rate-limit keys no longer contain the citizen's id (`push:<hmac>`), an empty
  client IP is rate-limited, IPv6 clients are keyed by /64, the in-memory limiter table cannot be exhausted.

### Upgrade notes

- **Login cookie name:** with a Secure, host-only, `Path=/` cookie the default name is now `__Host-eid_login` (was
  `eid_login`; an explicit `CookieName` is kept). **Logins in progress during the upgrade restart once.**
- **Custom rate-limit hooks** (`Config.RateLimit`, `RateRule.Func`) now receive `push:<hmac>` instead of
  `push:<idCode>` — update any hook that parsed the citizen id from the key.
- **PDF limits:** documents with more than 128 incremental updates (xref sections) or object streams with very many
  members are `PDF_INVALID` in ValidatePDF and are also refused by `Prepare` / `SealPDF`.
- **Later revisions:** a later revision whose signature fails integrity now makes the earlier signatures
  `modified_after_signing`.
- **Validator behaviour changes:** chains with a CA carrying nameConstraints or an unknown critical extension, weak RSA
  citizen keys, duplicate SERIALNUMBER/CN and an unknown `TrustConfig.RequiredLevel` are now errors (the production eID
  chain is unaffected).
- **New limits:** > 128 xref sections; xref stream `/W` entries outside 0…8 or rows of width 0; > 2^21 xref stream rows
  in total; multi-filter xref streams; > 32 MiB inflated xref + object streams; object-stream member lookup work
  > 1 GiB (all `PDF_INVALID`); per signature > 32 CMS certificates, RSA modulus > 8192 bits or exponent > 2^32−1,
  certificate/TSTInfo serial > 160 bits (`malformed_signature` / `timestamp_invalid`); DSS ≤ 8 MiB decoded in total;
  in-memory rate limiter `RateRule.MaxKeys` default 10 000.
- **New API:** seal registration `SealService.RegisterSealedPDF` (`POST /seal/{orgEtsi}/registrations`),
  `SealService.SealForDocument`, `pades.SealOptions.QR` (QR seal stamp, APPEARANCE_SPEC §6.5). Default `SealPDF`
  output is unchanged (golden v12 byte-identical).

### README: кодын жишээний коммент орчуулсан

- Юу: `README.en.md`, `README.zh-CN.md` дахь кодын жишээнүүдийн монгол коммент ба дэлгэцэнд харагдах жишээ мөр (reason, fileName, displayText г.м.)-ийг тус тусын хэл рүү орчуулсан. Танигч, API нэр, протоколын утга (`"mn"`, URL, хувилбар), бүтэц хэвээр; `README.md` өөрчлөгдөөгүй.
- Яагаад: орчуулсан хуудсуудын код нь монгол коммент үлдээсэн тул хагас орчуулагдсан байсан.
- Шалгасан: кодын мөр бүрийн комментоос өмнөх хэсэг (мөр утгаас бусад) `README.md`-тэй ижил эсэхийг скриптээр тулгасан; CI-ийн PR pipeline-аар батална.
### Docs

- README гурван хэлтэй боллоо: `README.en.md` (English), `README.zh-CN.md` (简体中文) — `README.md`-ийн бүрэн орчуулга (код блок, тушаал, нэр, URL, хувилбар хэвээр). Гурван файлын дээр хэлний сонголтын мөр нэмсэн; `README.md`-ийн «English summary» хэсгийг `README.en.md` руу заасан нэг мөрөөр сольсон (бүрэн орчуулга орлосон). Зөвхөн баримт — код өөрчлөгдөөгүй. Шалгалт: код блокуудыг эх README-тэй `diff`-ээр харьцуулсан; CI-ийн PR pipeline-аар батална.
### Security — cross-SDK hardening (behaviour changes; conformance corpus `rp-conformance/2`)

Independent reviews of the .NET (0.17.0) and Java (0.2.0) ports found gaps that were identical in every SDK. This
release closes them in Go (reference) together with the TypeScript SDK and publishes corpus version 2 so the .NET/Java
ports adopt the same rules mechanically (`testdata/conformance/README.md` §Changes).

- **Validator** (`ValidateAuth`, `ValidateSign`, `ValidateCertificateChoice`, `TokenService.AuthVerify`, My QR):
  - a citizen certificate with a weak RSA key — modulus < 2048 bits, or public exponent even or < 3 — is rejected
    (`*ValidationError` «гэрчилгээний RSA түлхүүр сул…», corpus key `cert.weak_key`); `NewValidator` returns an error
    when a trust anchor or intermediate has such a key;
  - a subject with more than one SERIALNUMBER or more than one CN is rejected (`subject.duplicate_identity`; My QR:
    `QR_CHAIN_INVALID`) — SDKs could otherwise read different citizens from the same certificate;
  - issuer allowlist (`AllowedIssuerSKIs`, default `CitizenIssuingCASKI`): when the issuer is found in the trust pool
    only ITS key identifier counts — the SKI, or the RFC 5280 method-1 identifier when the CA has no SKI extension. A
    leaf under an SKI-less CA could previously name the allowed CA in its own AKI and pass the allowlist. The leaf AKI
    is used only when no issuer is found (`AllowUntrusted`). Same fix in the My QR chain (`qrChain`);
  - an unknown `TrustConfig.RequiredLevel` is a `NewValidator` error (it was treated as QUALIFIED);
  - new `ValidateAuthOptions.VerifyUserChallenge`: compares `UserChallengeVerifier` even when it is empty (TS rule
    for a present-but-empty verifier); `eidlogin` sets it on the Web2App callback.
- **OCSP checker** (`NewOCSPChecker`): the given issuer must have issued the leaf (name, AKI/SKI, signature, CA, RSA
  ≥ 2048) before any cache lookup or network call — else `OCSPError{Kind: no_issuer}`; the response's CertID
  (issuerNameHash/issuerKeyHash, SHA-1/256/384/512) must match the issuer — else `invalid`; a delegated responder
  with a weak RSA key is `signature`.
- **RP-API paths**: an empty, `.` or `..` path parameter (ETSI id, document number, session id, …) is rejected with
  `ErrInvalidPathParameter` before any request, for every service (check in the shared HTTP layer, `routes.go`).
- **eidlogin**:
  - the default login cookie name is `__Host-eid_login` when the cookie is Secure, has no Domain and Path is `/`
    (otherwise `eid_login`; an explicit `CookieName` is kept). **Logins in flight during the upgrade restart once.**
    A request with more than one cookie of that name is treated as unbound (status `EXPIRED`, callback
    `eid_error=expired`);
  - rate-limit keys never contain the citizen's id: `push:<pushKey>` (the audit HMAC) in the built-in limiter and in
    `Config.RateLimit` / `RateRule.Func` hooks — **a custom hook that parsed `push:<idCode>` must be updated**;
  - with `ClientIP` configured, an empty client IP is the shared `start:unknown` bucket instead of no limit; IPv6
    clients are keyed by their /64 prefix;
  - the in-memory limiter, when its table is full, counts new keys in one shared overflow bucket instead of refusing
    them (existing counters are never evicted); new `RateRule.MaxKeys` (default 10 000).
- **Corpus `rp-conformance/2`**: 2 new reason keys, 11 new rp-validate cases, 7 new OCSP cases, 10 new eidlogin
  scenarios, one changed scenario (`rate-limit-keys`), 12 new PKI files; v1 PEMs unchanged. Generator
  `conformance_gen_test.go` (`go test -run TestConformanceCorpus -update-conformance`).
- Where: `validator.go`, `qr.go`, `ocsp.go`, `routes.go`, `client.go`, `eidlogin/eidlogin.go`; tests `hardening_test.go`,
  `eidlogin/hardening_test.go`, `conformance_test.go`, `eidlogin/conformance_test.go`.
### Changed (behaviour — validator, fail-closed chain rule shared with the TS SDK)

- `Validator` (ValidateAuth, ValidateSign, ValidateCertificateChoice, TokenService.AuthVerify — every path through
  `verifyChain`) and the «Миний QR» signer chain (`qrChain`, error `*QRError` `QR_CHAIN_INVALID`) now reject, after a successful `crypto/x509` Verify, a certificate
  path that
  1. contains a CA (trust anchor included) carrying a nameConstraints extension (2.5.29.30), critical or not,
     **even when the leaf satisfies the constraints** — previously accepted when satisfied. Error:
     `*ValidationError` «гэрчилгээний гинж хүчингүй: CA-д name constraints байна (SDK үнэлдэггүй — fail-closed)».
  2. contains, in the leaf or any CA, a critical extension outside {subjectKeyIdentifier, keyUsage, subjectAltName,
     basicConstraints, nameConstraints, cRLDistributionPoints, certificatePolicies, authorityKeyIdentifier,
     extKeyUsage, authorityInfoAccess} — previously critical extensions that Go's x509 parser understands
     (policyConstraints 2.5.29.36, policyMappings 2.5.29.33, inhibitAnyPolicy 2.5.29.54, …) were accepted. Error:
     «гэрчилгээний гинж хүчингүй: үл таних critical extension».
  If several valid paths exist, any path without such a CA still succeeds. The real eID chain (01 → 02 → 03 → 04)
  has neither, so production citizen certificates are unaffected. Why: owner decision 2026-11-26 — one rule in every
  SDK (TS `validator.ts` already behaved this way; .NET/Java ports follow the corpus). Where: `qr.go` `qrChain`, `validator.go`
  `verifyChain`, `criticalUnhandled`, `caFailClosed`; tests `chain_test.go` (satisfied name constraints, critical
  inhibitAnyPolicy) and `rp-validate` corpus cases `auth-chain-name-constraints`, `auth-chain-critical-inhibit-any-policy`.

### Added (tests)

- `testdata/conformance/` (`rp-conformance/1`): language-neutral corpus for all RP SDKs — `rp-validate/cases.json`
  (fixed test PKI, auth/sign/certificate-choice cases with raw session JSON, stored ACSP context, digest, options, fixed
  `now`, expected identity/level or error class + stable reason key), `wire/cases.json` (request method/path/headers/body
  and canned response → parsed result for auth/sign/certificate-choice start and session poll), `interactions_golden.json`,
  `acsp_v2.json`, `ocsp/cases.json` (OCSP checker scenarios with HTTP replay), `eidlogin/scenarios.json` (login backend
  protocol: start/status/callback JSON, cookie attributes, decoy indistinguishability, rate-limit keys, audit events),
  `manifest.json` (SHA-256 of every file, pins of the frozen CA `devicelink_golden.json` and `myqr_vectors.json`) and a
  README describing the format for the .NET/Java ports. Generator `conformance_gen_test.go`
  (`go test -run TestConformanceCorpus -update-conformance`), deterministic (committed test keys, fixed clock);
  `TestConformanceCorpus` fails when the committed corpus is stale. The Go SDK runs the whole corpus
  (`conformance_test.go`, `eidlogin/conformance_test.go`). Verified: `go test ./...` and `go vet ./...` on the macmini;
  CI on the PR.
### Added — organisation e-Seal registration (CA V158, PR #78) and the QR seal stamp writer

- **What:** `(*eid.SealService).RegisterSealedPDF(ctx, orgEtsi, eid.SealRegistration)` → `POST /seal/{orgEtsi}/registrations`
  (201 `Created` / 200 replay, `eid.SealRegistered` = `PDFSignatureRegistered`); body `eid.SealRegistration` = CA
  `dto.SealRegisterRequest` (`docID, revIndex, cms, fileName?, inSha256, sigRevSha256, outSha256, priorCmsSha256?,
  priorRevisionSha256?`), `SealRegistration.Validate()` = the CA's `normalizeSealRegister` format rules (offline);
  409 `PRIOR_MISMATCH` retry via `PriorSignatures` (same combinations as `RegisterSignature`). New codes
  `CodeSealNotFound`, `CodeSealDocMismatch`, `CodeDocIDReserved`; `eid.SealRegisterErrorCodes` = discovery
  `seal.registerErrorCodes`. `(*eid.SealService).SealForDocument(ctx, orgEtsi, digest, docID, revIndex)` — `POST
  /seal/{orgEtsi}` with the V158 `{docId, revIndex}` reservation (SHA-256 only); `Seal` sends the old body unchanged.
- **pades:** `SealOptions.QR` (QR seal stamp, APPEARANCE_SPEC §6.5 — needs a `pades.DocumentSealer`, reserves docId/revIndex
  at seal time; QR + `Invisible` or a signed input without a resolvable docId → `REQUEST_INVALID`), `SealOptions.DocID`,
  `SealOptions.FileName`; `Completed.SealRegistration` (set by `SealPDF` when a docId exists) and
  `pades.SealRegistration(*Completed)`. Default `SealPDF` output is unchanged (QR-less, golden v12 byte-identical).
- **Why:** the CA registers seals since 2026-11-25 (CA changelog «SDK writer-ууд (QR тамга + бүртгэл, багц 3)»); the CA
  and TS validators and the `/verify` bundle (TS 0.49.0) already implement §6.5, which was the gate for a QR writer.
- **Golden:** no new bytes — `SealPDF{QR}` reproduces golden v13 `seal-qr-visible(-en)` DTBS (`TestSealPDFQRMatchesGolden`);
  tag stays `pades-golden-v13`.
- **Where:** `sealregister.go`, `seal.go`, `routes.go`, `client.go`, `pades/seal.go`, `pades/complete.go`; tests
  `sealregister_test.go`, `pades/seal_register_test.go`, `contract_test.go` (`TestContractSealRegistration`, `TestContractSealDTO`);
  `pades/APPEARANCE_SPEC.md` §6.4/§6.5, README (mn/en/zh-CN) §7.3.
- **Verified:** `go vet ./...`, `go test ./...` on the macmini; PR CI.
### Security — ValidatePDF hardening (validate corpus v15)

Two independent reviews of the .NET and Java ports of `ValidatePDF` found weaknesses that were already in this
reference implementation (and in the TypeScript SDK). Fixed here together with the TS SDK; 13 new conformance cases in
`pades/testdata/validate` (`manifest.version` 15, README «v14», «v15») let the ports prove the same behaviour. All 67
earlier cases keep their exact reports.

- **Shadow attack** (`pades/internal/validate/revisions.go` `diff`): an object of the signed revision whose stream
  `/Length` ran past the signed bytes, completed by a later (e.g. DSS-only) revision, was never re-parsed because its
  xref entry was unchanged — the signature stayed `valid`. Every unchanged in-use object (and its object stream) must now
  parse completely inside the signed revision, else `modified_after_signing`.
- **Later-signature trust** (`extract.go`): only later signatures that pass integrity count as signature-only
  extensions. A forged later revision with a visible stamp no longer keeps earlier signatures `valid`. The stamp's
  `/Name` is deliberately not compared with the certificate name (corpus v15, `later-stamp-name-mismatch` stays
  `valid`): the released eID desktop client writes the Cyrillic portal name there while the certificate name is Latin,
  `PrepareOptions.SignerName` may set any name, and an untrusted signer chooses its own certificate name anyway;
  `signer_name` always comes from the certificate.
- **`platform_attested`** (`validate.go`): reported only when the document is covered or extended only by signatures —
  never together with `modified_after_signing`.
- **Weak signature algorithm** (`extract.go`): a SHA-1/MD5 SignerInfo signature algorithm (`sha1WithRSAEncryption`,
  `ecdsa-with-SHA1`, …) is `weak_algorithm` even with a SHA-256 digest.
- **DoS** (no signature needed): the structure pre-check (`nesting.go`) now rejects (`PDF_INVALID`) > 128 xref sections,
  xref stream rows of width 0 or `/W` entries outside 0…8, > 2^21 xref stream rows in total, multi-filter xref streams,
  more than 32 MiB of inflated xref + object streams, and object-stream member lookups whose work (header pairs ×
  inflated length) exceeds 1 GiB — the external reader (`github.com/gerege-systems/pdf`) re-inflates an object stream
  for every member (a 1.2 MB file took hours). Per signature: > 32 CMS certificates, an RSA modulus > 8192 bits or
  exponent > 2^32−1, or a certificate/TSTInfo serial > 160 bits → `malformed_signature` (timestamp: `timestamp_invalid`).
  DSS: ≤ 8 MiB decoded in total, duplicate references read once, each OCSP/CRL parsed and verified once per validation.
- Behaviour visible to integrators: documents with more than 128 incremental updates or object streams with very many
  members now get `PDF_INVALID`; a later revision whose signature fails integrity makes the earlier signatures
  `modified_after_signing`.
- Checked: `go vet ./...`, `go test ./...` (new `TestValidatePDFReaderDoS` with time bounds, `TestBoundedCert`,
  `TestExtractDSSDedupe`, `TestValidatePDFLaterStampNameNotCompared` (Latin and Cyrillic `/Name` ≠ certificate name),
  `TestValidateGolden` v15; the new corpus inputs run against the previous code: shadow,
  later-signature, doc-signer, weak-algorithm cases were `valid`/`platform_attested`, `objstm-many-members` did not
  finish in 20 s).

## v0.31.0 — 2026-11-25

> **Upgrade notice (integrators should upgrade before QR seal stamps are issued):**
> - This release teaches the VALIDATOR the organisation seal stamp with a QR (APPEARANCE_SPEC §6.5); `SealPDF` still draws the QR-less stamp — no writer emits the QR variant yet.
> - `Prepare` on an already-signed document now takes the docId from a verified e-Seal stamp's QR marker when there is no verify page (§6.6); citizen-only documents behave exactly as in v0.30.0.
> - Validators in Go SDK <= v0.30.0 and TS SDK <= 0.48.x will report earlier signatures as modified on a PDF that later receives a QR seal stamp — upgrade before QR seal stamps start to be issued.

### Fixed — §6.6 step 2.2 (`docIDFromStamps`) no longer depends on xref order for malformed objects

- What: Go now matches the TypeScript port. The lookup first counts widgets per verified e-Seal signature (raw `/V`
  reference compared with the verified set, never resolved; count + first widget, O(xref objects)), then reads only
  the stamps of single-widget signatures. Only a single-widget candidate's own `/AP`, `/N`, `/Length` and stream reads
  (including an indirect `/DecodeParms`) → `PDF_INVALID`; unreadable objects elsewhere in the walk (indirect `/FT`, a
  non-seal `/V`, the first widget of a signature with 2+ widgets) are skipped. Before, Go returned `PDF_INVALID` for
  these depending on where they sat in the xref.
- Why: two conforming ports must never disagree, and the result must not depend on xref order. Counting without
  resolving `/V` also keeps the work linear when an appended update adds many widgets pointing at a large signature.
- Where: `pades/verify.go` (`docIDFromStamps`, `readStamp`); APPEARANCE_SPEC §6.6 step 2.2 (failure rule, order,
  note that the marker is read from the latest xref and is not tied to the e-Seal's signed revision).
- Tests: `TestDocIDFromStampsMalformed` (each case with the malformed objects before and after the valid candidate),
  `TestDocIDFromStampsManyWidgets` (200 000 appended widgets). No golden/testdata change; validator and `SealPDF`
  untouched. Verified in CI.
### Added — validators learn the e-Seal stamp with QR (APPEARANCE_SPEC §6.5, golden v13)

- This release only teaches
  validators the new variant; `pades.SealPDF` still emits the QR-less seal stamp of v0.30.0 (byte-identical, checked
  against the v12 golden DTBS), and there is no public option for the QR (it arrives with seal registration). Writers must not emit the QR seal stamp yet; this remains the rule for the next release.
- APPEARANCE_SPEC §6.5: the QR seal stamp is the citizen stamp (§3) with the seal label, no role line (even with a CMS
  claimedRole) and `trim(/Name)`; it starts with the `/EIDVerify` marker like the citizen stamp (≥ 45 pt high).
- §6.3 (validator): for an e-Seal certificate the `/EIDVerify` marker at the start of the form stream's `/Length` bytes
  selects the QR variant (step-6 checks: rev = position, docId = verify-page docId when present); no marker → the
  QR-less v12 stamp; no fallback between them. Every cross-combination fails closed. Stamps of different signers
  carrying different docIds are not tampering.
- §6.6 (Prepare docId) on a signed document: verify-page link → else the earliest-signed `/EIDVerify` stamp of a
  verified **e-Seal** signature (citizen stamps are never a source; indirect `/V`, one widget per signature, marker rev =
  the signature's position, `/Filter` absent or direct null; a failure reading that stamp → `PDF_INVALID`) → else the
  caller's `docId` (explicit opt-in) → else empty. A found docId and a different caller `docId` → `REQUEST_INVALID`.
  **No random docId on a signed document** (the CA rejects rev > 1 registrations for unknown docIds): a visible
  signature with no docId stays `REQUEST_INVALID`, as in v0.30.0. Unsigned documents are unchanged.
- **Behaviour change for invisible signatures:** on a signed document with a marked (QR) e-Seal stamp and no verify page,
  `Prepared.DocID` is now the stamp's docId (before: the caller's `docId` or ""), and a different caller `docId` is
  `REQUEST_INVALID`. Visible citizen signatures after a QR seal reuse its docId (before: `REQUEST_INVALID`). Documents signed only by
  citizens resolve exactly as in v0.30.0.
- Golden v13: 7 prepare/complete cases (`seal-qr-*`, `citizen-then-seal-qr`, `seal-qr-then-citizen`,
  `seal-qr-then-seal-qr`, `sealv12-then-citizen`; manifest flag `sealQr`) and 20 validate cases (9 positive incl. two
  controls, 11 negative); all earlier goldens byte-identical. Generated on the CI runner.

## v0.30.0 — 2026-11-24

> **Upgrade notice (integrators must upgrade):**
> - `pades.SealPDF` output is now **visible by default** (an organisation e-Seal stamp on the last page);
>   `SealOptions{Invisible: true}` restores the previous invisible output byte-for-byte.
> - Validators in Go SDK ≤ v0.29 (and TS SDK < 0.48) report every earlier signature as **modified** on a PDF that got a
>   visible seal stamp after them, and Go SDK ≤ v0.29 `Complete` **fails self-validation** when signing such a PDF.
>   Upgrade to Go SDK v0.30.0 / TS SDK 0.48.0 (the CA `/v3/validate/pdf` already accepts the stamp, APPEARANCE_SPEC §6.3).

### Tests — иргэний гарын үсгийн дараа тамгалах (`TestSealPDFAfterCitizenSignature`)

- **Юу:** иргэний PIN2 гарын үсэгтэй (verify хуудас + DSS) PDF-ийг `SealPDF`-ээр тамгалах, мөн эсрэг дараалал (тамга →
  иргэн): хоёр гарын үсэг хоёулаа valid PAdES-BASELINE-LT (usage "sign" ба "seal"), хоёр дахь нь цэвэр incremental append
  (өмнөх файл яг угтвар).
- **Яагаад:** `TestSealPDF` зөвхөн гарын үсэггүй PDF-ийг тамгалдаг байсан — иргэний гарын үсэг тамгалалтаар эвдрэхгүйг
  батлах тест байгаагүй.
- **Хаана:** `pades/seal_test.go` (тест + `citizenSign` helper). Бүтээгдэхүүний код өөрчлөгдөөгүй.
- **Шалгалт:** PR-ийн CI (go test -race).
### Fixed — харагдах дардасны validator: урт /Name-ийг эрт татгалзана; мөр таслалт хязгаартай

- **Юу:**
  - `ValidatePDF` (own-signer, харагдах widget — `ownVisible`): Sig толийн `/Name` нь `ownTextLimit`-ээс (256 байт) урт
    бол дардсыг дахин үүсгэхээс өмнө татгалзана. Дүгнэлт өөрчлөгдөөгүй (`sigValue` ийм нэрийг аль хэдийн татгалздаг —
    эхний гарын үсэг `modified_after_signing`); олон мегабайт `/Name` квадрат мөр таслалтыг ажиллуулахаа больсон (TS SDK
    0.48.0-ийн засвартай ижил).
  - `wrapLimit` (дардас/verify хуудасны мөр таслалт): `maxLines`-аас илүү мөр гармагц цааш мөр үүсгэхгүй — гаралт
    байт-ижил (golden өөрчлөгдөөгүй).
  - Үг хэллэг: e-Seal гэрчилгээний EKU нөхцөл = «EKU-ийн зорилго байхгүй (extendedKeyUsage алга эсвэл хоосон)» —
    `APPEARANCE_SPEC.md` §6.1, `eid.IsSealCertificate`, `sealCertificate`-ийн тайлбар, README (код өөрчлөгдөөгүй).
- **Яагаад:** v0.30.0-ийн review-ийн дагалдах засвар.
- **Хаана:** `pades/internal/validate/appearance.go`, `pades/internal/core/vpage.go`, `pades/APPEARANCE_SPEC.md`,
  `seal.go`, `README.md`; тест `pades/internal/validate/appearance_test.go` (`/Name 256 байтаас урт`).
- **Шалгалт:** PR-ийн CI (go test -race, golden — нэг ч golden/testdata өөрчлөгдөөгүй).
### Changed — `pades.SealPDF`: харагдах байгууллагын тамганы дардас (анхдагч)

- **Юу:** `SealPDF` анхдагчаар баримтын сүүлийн (eID verify биш) хуудсанд байгууллагын **тамганы дардас** үлдээнэ:
  байгууллагын нэр, «eID Mongolia-аар тамгалсан» / «Sealed with eID Mongolia», тамгалсан цаг — QR, холбоос, үүрэггүй
  (`pades/APPEARANCE_SPEC.md` §6). Байршил: 220 × 64 pt, баруун доод булан (36 pt; жижиг хуудсанд багтаана, дардас
  багтахгүй бол үл харагдах тамга — `Completed.Placement` nil), агуулгатай давхцвал PLACEMENT_SPEC-ээр чөлөөт байрлал
  руу, чөлөөт газаргүй бол баруун доод буланд (`overlap`). Шинэ `SealOptions.Appearance`
  (байршлыг дуудагч өгнө, `Exact` ч), `SealOptions.Invisible`, `Completed.Placement`, тогтмолууд `SealStampWidth/Height/Margin`.
  Дардасны хувилбарыг ЗӨВХӨН гарын үсэг зурагчийн гэрчилгээ сонгоно (e-Seal гэрчилгээ: CA биш, keyUsage = nonRepudiation
  ба digitalSignature-гүй, EKU-гүй) — иргэний дардас өөрчлөгдөөгүй (golden v1–v11 байт-ижил). Validator (`ValidatePDF`,
  own-signer профайл) e-Seal гэрчилгээнд зөвхөн тамганы дардсыг, бусдад зөвхөн иргэний дардсыг хүлээн авна (таарахгүй бол
  өмнөх гарын үсэг `modified_after_signing`).
- **Зан өөрчлөлт (RP):** `SealPDF`-ийн анхдагч гаралт одоо ХАРАГДАНА. `SealOptions{Invisible: true}` өмнөх үл харагдах
  гаралтыг байт-ижил сэргээнэ.
- **Анхаар:** энэ хувилбараас ӨМНӨХ шалгагчид (CA `/v3/validate/pdf`, TS SDK `validatePdf`) тамганы дардсыг таньдаггүй тул
  түүний өмнөх бүх гарын үсгийг өөрчлөгдсөн гэж мэдээлнэ. CA ба TS SDK-ийн validator §6.3-ыг гаргахаас өмнө RP харагдах
  тамга ашиглахгүй (`Invisible: true`).
- **Release:** CA `/v3/validate/pdf` (§6.3) ба TS SDK 0.48.0 гарсны дараа v0.30.0-оор гаргасан.
- **Хаана:** `pades/seal.go`, `pades/prepare.go`, `pades/complete.go`, `pades/internal/core/appearance.go`,
  `pades/internal/core/signature.go`, `pades/internal/validate/{appearance,extract}.go`; спец `APPEARANCE_SPEC.md` §6,
  `PLACEMENT_SPEC.md` §1, `PROFILE.md`; golden v12 (`testdata/golden` seal тохиолдлууд, `testdata/validate` 5 тохиолдол).
- **Шалгалт:** PR-ийн CI (go test -race; golden-external pyHanko/qpdf).

## v0.29.0 — 2026-11-20

### Added — RP-ийн санаачилсан тамганы эрхийн хүсэлт (`Seal.RequestGrant`, `GrantStatus`, `WaitForGrant`, `Organization.SealGrants`)

- **Юу:** CA V156-ийн (ca-eidmongolia-mn PR #62) замууд:
  - `c.Seal.RequestGrant(ctx, orgEtsi, sessionID)` — `POST /seal/grants {orgEtsi, sessionId}` → 202 `*SealGrant`
    (`GrantID`, `OrgEtsi`, `Status`, `ExpiresAt`, `ApprovedAt?`, `RevokedAt?`, `Failure?`); хоосон оролт сүлжээнд гарахгүй.
  - `c.Seal.GrantStatus(ctx, grantID)` — `GET /seal/grants/{grantId}`.
  - `c.Seal.WaitForGrant(ctx, grantID, *SealWaitOptions)` — APPROVED хүртэл; REJECTED / EXPIRED / FAILED / REVOKED /
    хугацаа → `*SealGrantError` (`Outcome`, `Failure`; `SealGrantTimeout`); Retry-After-ийг дагана (`WaitForCertificate`-тэй ижил).
  - `c.Organization.SealGrants(ctx, personEtsi)` — `GET /organization/seal-grants/etsi/{personEtsi}` (PKI_READ) →
    `*OrgSealGrantsResponse` (байгууллага бүр + `OrgSealGrant`: RP нэр/домэйн, төлөв, огноо, батлагч, тамгалалтын тоо;
    статистик боломжгүй үед `SealCount`/`SealCount30d` nil).
  - Алдааны sentinel-ууд: `ErrRPNotRegistered`, `ErrNotOrgCEO` (403 `*ForbiddenError`), `ErrAuthSessionNotFound`,
    `ErrOrgNotFound`, `ErrAuthSessionWrongFlow`, `ErrAuthSessionNotCompleted`, `ErrAuthSessionTooOld`,
    `ErrAuthSessionAlreadyUsed`, `ErrRPNotActive`, `ErrSealGrantAlreadyApproved`, `ErrRPPermissionsFull`,
    `ErrSealGrantNotFound` (`*APIError`); `SealGrantErrorCodes`. `maskPath` нь `/seal/grants/{id}`-г нууна.
- **Яагаад:** RP (эхний хэрэглэгч — eidmongolia.mn портал) байгууллагын тамганы эрхийг операторгүйгээр, Гүйцэтгэх
  захирлын PIN2 зөвшөөрлөөр авах.
- **Хаана:** `seal_grant.go`, `errors.go` (`APIError.Is`, `ForbiddenError.Is`, `identifierInPath`), `routes.go`, `README.md`
  §3.10; тест `seal_grant_test.go` (fake сервер: биеийн талбар DisallowUnknownFields, код бүрийн sentinel/төрөл, 429
  Retry-After, wait-ийн төгсгөлийн төлвүүд, timeout/cancel, null/дутуу статистик).
- **Шалгалт:** PR-ийн CI (go test -race, vet, staticcheck, govulncheck, contract — шинэ 3 зам live discovery-д бий).
- **Гэрээний тест:** `TestContractSealErrorCodes` нь `endpoints.seal.grant_request` / `grant_status`-ийн кодуудыг
  `SealGrantErrorCodes`-оор таньж, тэдгээр түлхүүрийн гол кодуудыг шаардана (CA V156 гарсны дараа өдөр тутмын contract улаан
  болох байсан).

## v0.28.1 — 2026-11-16

### Fixed — LTV: хариугүй OCSP responder `pades.Complete`-ийг CA гэрчилгээ тус бүрд 10 с саатуулахаа больсон

- **Юу:** `Complete`-ийн LTV (DSS) цуглуулалтын дараалал гэрчилгээний **үүргээр** (host нэрээр биш):
  - гинжийн эхний (end-entity: иргэн, TSA) гэрчилгээ — OCSP эхэлж (10 с timeout, `thisUpdate > genTime` дүрэм, дахин
    оролдлого өөрчлөгдөөгүй), CRL-ийг мөн татаж хоёуланг нь шигтгэнэ (өмнөхтэй ижил); хүчинтэй OCSP-гүй бол CRL;
  - CA гэрчилгээ (гинжийн бусад) — CRL эхэлж (толин хуулбар, шалгалт өөрчлөгдөөгүй); хүчинтэй CRL авбал тэр гэрчилгээний
    OCSP responder руу хүсэлт **илгээхгүй**; хүчинтэй CRL-гүй бол л OCSP (10 с timeout).

  Гэрчилгээ бүрийн таталт тусдаа goroutine-д зэрэг (тоо = гинжийн урт), үр дүн гинжийн дарааллаар; буцахаас өмнө (алдаа,
  цуцлалт ч) бүгдийг цуцалж хүлээнэ. Хүлээн авах дүрэм (`fetchOCSP`, `crlCovers`) хөндөгдөөгүй; «revoked» (OCSP эсвэл CRL)
  хатуу алдаа; хүчинтэй нотолгоогүй бол `LTV_UNAVAILABLE`. `fetcher`-ийн CRL кэш mutex-тэй.
- **Гаралт өөрчлөгдсөн:** эрүүл гинжид CA гэрчилгээ (04/03/02) DSS-д зөвхөн CRL-ээр орно — 04-ийн OCSP хариу DSS-ээс
  хасагдана (`/OCSPs` 3 → 2). pades golden **v11** (`pades-golden-v11`; v10 татгалзсан) — `go test ./pades -run Golden
  -update`-ийг PR-ийн CI runner дээр ажиллуулж (түр job) гаралтыг өөрчлөлтгүй commit хийсэн: 44 кейс хэвээр; 40 гаралтын
  `outSha256`, өмнөх гаралт дээр зурсан 14 кейсийн prepare/TSA (`http/48…61`); `ocsp.pki.test/03` fixture хасагдсан;
  алдааны 4 кейс өөрчлөгдөөгүй. `pades/testdata/validate/manifest.json` (мөн `-update`-ээр): golden гаралтыг уншдаг
  4 кейсийн (`multi-revision`, `multi-revision-nopage`, `visible-second`, `visible-twice`) зөвхөн 2 дахь гарын үсгийн
  TSA serial өөрчлөгдсөн — дүгнэлт/problems хэвээр. `ProfileVersion` `pades-client/1` хэвээр (конвенц: golden tag-аар хувилбарлана).
  Native SDK-ууд (TS, .NET, Swift, Android) `pades-golden-v11`-тэй синк хийнэ.
- **Яагаад:** үндэсний CA-ийн гэрчилгээнүүдийн (02 Mongolian National Issuing CA, 03 Gerege Issuing CA) AIA OCSP холболт
  хүлээж аваад хариулдаггүй тул гарын үсэг бүр 2 × 10 с саатаж байв (CRL нь `crl.eidmongolia.mn` толиноос ирдэг). Эзэмшигчийн
  шийдвэр: шаардлагагүй үед CA-ийн OCSP руу огт хандахгүй (.NET, TS, Swift, Android SDK-д ижил дүрэм).
- **ValidatePDF:** өөрчлөгдөөгүй — онлайн цуцлалтыг зөвхөн 04/05-ийн олгосон гэрчилгээнд асуудаг.
- **Хаана:** `pades/ltv.go` (`collectLTV`, `ltvJob.run`, `validCRLs`, `firstOCSP`), `pades/fetch.go` (`timeout`, mutex);
  тест `pades/ltv_concurrent_test.go` (эрүүл гинж — CA-ийн OCSP хүсэлт 0; хариулдаггүй жинхэнэ сокет — сервер 0 хүсэлт;
  CA CRL 404 / хог / хугацаа дууссан / өөр олгогчийн → OCSP, OCSP ч хүчингүй бол алдаа; leaf-ийн удаан OCSP-г хүлээнэ,
  хариугүй бол timeout-ын дараа CRL; revoked хатуу (CA CRL, CA OCSP нөөц, leaf OCSP, leaf CRL); дуудагчийн цуцлалт;
  буцахад идэвхтэй хүсэлт 0); `golden_test.go`, `revocation_test.go`-ийн тестийн transport goroutine-д аюулгүй.
  README, PROFILE.md §8, WIRE.md §5.
- **Шалгасан:** локалд зөвхөн `gofmt -l`; `go vet`, `go test -race`, staticcheck — GitHub Actions CI.

## v0.28.0 — 2026-11-16

### Added — `Person.Nationality`, `PersonSummary.Nationality` (иргэний харьяалал)

- **Юу:** `eid.Person.Nationality` (session-ий `person.nationality`) ба `eid.PersonSummary.Nationality` (`GET /v3/person/summary/etsi/{personEtsi}`-ийн `nationality`) — `string`, `omitempty`. Гурван том латин үсэг (ISO 3166-1 alpha-3, ICAO 9303; `MNG`, `USA`, `DEU`; `XXA` мэт ICAO тусгай код ч байж болно). Заавал биш: мэдэгдэхгүй бол `""`. Гэрчилгээний улс БИШ. SDK утгыг шалгахгүй, хэвээр дамжуулна. `Person` харьцуулагдах хэвээр (`*person == Person{}` — зөвхөн nationality-той person хоосон гэж тооцогдохгүй).
- **Яагаад:** CA хоёр хариунд нэмэлт заавал-биш `nationality` талбар нэмсэн; өмнө нь RP зөвхөн `Raw`-аар хүрдэг байсан. Нэмэлт өөрчлөлт тул MINOR (v0.28.0).
- **Хаана:** `types.go`, `person.go`; тест `portal_gaps_test.go` (`TestSessionPersonNationality`, `Summary` тест); README §person талбарын жагсаалт. `contract_test.go` person талбарыг тоочдоггүй тул өөрчлөөгүй.
- **Шалгасан:** локалд зөвхөн `gofmt -l`; `go vet`, `go test -race` — GitHub Actions CI.

## v0.27.0 — 2026-11-12

### Added — тамганы 409-ийн sentinel-ууд, `SealErrorCodes`; `pades.KeyMedium*` (`server_software` / `server_hsm`)

- **Юу:** `eid.CodeSealNotIssued`, `CodeSealCertRevoked`, `CodeSealKeyUnavailable`, `CodeSealCertExpired`, `CodeSealCertNotYetValid` ба sentinel `eid.ErrOrgNotActive`, `ErrSealNotIssued`, `ErrSealCertRevoked`, `ErrSealKeyUnavailable`, `ErrSealCertExpired`, `ErrSealCertNotYetValid` (`*APIError.Is` — серверийн `code`-оор; `ErrOrgNotActive` нь OnBehalfOf-ийн 403 `*ForbiddenError`-той ч таарна — `*ForbiddenError.Is` шинэ). `eid.SealErrorCodes` — тамганы замуудын есөн код. `pades.KeyMediumToken` / `KeyMediumPhone` / `KeyMediumServerSoftware` / `KeyMediumServerHSM` / `KeyMediumUnknown` — `SignatureReport.KeyMedium`-ийн утгууд (`ValidatePDF` `phone` | `unknown` хэвээр — golden өөрчлөгдөөгүй). `*APIError`-ийн `Status` / `Code` / `Body` хэвээр — өмнөх салаалалт эвдрэхгүй.
- **Яагаад:** CA (2026-11-12, прод) тамганы 409 бүрд тогтвортой `code` нэмсэн (HTTP статус хэвээр), `GET /seal/certificate/{orgEtsi}` цуцлагдсан / хугацааны гадна / олгогдоогүй гэрчилгээнд 200 биш 409 буцаадаг болсон, `POST /v3/validate/pdf`-ийн `key_medium` нь eID-ийн тамганд `unknown` биш `server_software` / `server_hsm`. RP-ийн `SEAL:<orgEtsi>` эрхийг одоо байгууллагын улсын бүртгэлээр баталгаажсан ADMIN PIN2-оор зөвшөөрнө (зөвшөөрөх хүртэл 403) — README-д тусгасан.
- **Хаана:** `seal.go`, `errors.go`, `pades/validatepdf.go`, `pades/seal.go` ба `pades/internal/validate/validate.go` (тайлбар); тест `seal_test.go` (`TestSeal_ConflictCodes` — код бүр `Seal` / `Certificate` / `RequestCertificate`-д, 403, танигдаагүй code), `pades/seal_test.go`, `contract_test.go` (`TestContractSealErrorCodes` — discovery-ийн `endpoints.seal.*`-д нэрлэсэн code бүр `SealErrorCodes`-д); README §3.10 («Тамганы эрх, түлхүүр, хүчинтэй хугацаа», кодын хүснэгт), §7.2 (`key_medium`), English.
- **Шалгасан:** локалд зөвхөн `gofmt -l`; `go vet`, `go test -race`, staticcheck, гэрээний тест (live discovery) — GitHub Actions CI. Амьд discovery-ийн `endpoints.seal.*` тайлбарыг гараар тулгасан.

## v0.26.0 — 2026-11-12

### Added — тамганы үйлчилгээний унтраалга: `ErrSealServiceDisabled` (503 `SEAL_SERVICE_DISABLED`)

- **Юу:** `eid.CodeSealServiceDisabled`, sentinel `eid.ErrSealServiceDisabled` (`*APIError.Is` — серверийн `code`-оор; мөн `*SealRequestError.Is` — `Failure` = `SEAL_SERVICE_DISABLED`), `APIError.Service` (алдааны биеийн `service`: `eid.SealServiceIssuance` = `"issuance"` | `eid.SealServiceSealing` = `"sealing"`). `*APIError.Retryable()` энэ кодод үргэлж false (Retry-After байсан ч) — `WaitForCertificate` ба `pades.SealPDF` давтахгүй, алдааг хэвээр буцаана. Хүсэлтийн `Failure`-ийн кодод `SEAL_SERVICE_DISABLED` нэмэгдсэн (баримтжуулалт). `GET /seal/certificate/{orgEtsi}/requests/{requestId}` зам `rpRoutesUndiscovered`-оос `rpRoutes` руу (discovery `endpoints.seal.certificate_request`); `maskPath` нь `/requests/{id}`-г ч нууна (`TestMaskPathAllRoutes`). Гэрээний тест `TestContractSealSwitches` — discovery-ийн `seal` блок (`issuanceEnabled`, `sealingEnabled`, `disabledCode`). Тайлбар: `CertificateLevel` нь гэрчилгээнээс өөрөөс нь гарна.
- **Яагаад:** CA (2026-11-12) тамганы гэрчилгээний олголт ба тамгалалтыг оператор тус тусад нь платформ даяар унтраадаг болсон: `POST /seal/certificate/{orgEtsi}` ба `POST /seal/{orgEtsi}` нь `503 {"error","code":"SEAL_SERVICE_DISABLED","service"}` (Retry-After-гүй) буцаана; унтраалттай үед батлагдсан хүсэлт `FAILED` + `failure: "SEAL_SERVICE_DISABLED"`. RP үүнийг түр алдаанаас (STATE_UNAVAILABLE г.м.) ялгаж, автоматаар давтахгүй байх ёстой.
- **Хаана:** `seal.go`, `errors.go`, `client.go` (`errorService`), `routes.go`, `pades/seal.go` (тайлбар); тест `seal_test.go` (`TestSeal_ServiceDisabled` — хоёр зам, давталтгүй, FAILED хүсэлт; `TestSeal_Other503Unchanged`), `pades/seal_test.go`, `contract_test.go`; README §3.10 «Үйлчилгээний унтраалга», §7.3, English.
- **Шалгасан:** локалд gofmt, `go vet ./...` (+ `-tags contract`), `go test ./...`, `GOOS=linux GOARCH=amd64 go build ./...` (CGO_ENABLED=0); гэрээний тест (live discovery) ба `-race` — GitHub Actions CI.
- **Үлдсэн:** `TestContractSealSwitches` нь CA-ийн `seal` блок прод-д гарсны дараа л ногоон.

## v0.25.0 — 2026-11-09

### Added — тамганы гэрчилгээ олгуулах: `RequestCertificate` / `CertificateRequest` / `WaitForCertificate`

- **Юу:** `c.Seal.RequestCertificate(ctx, orgEtsi)` — `POST /seal/certificate/{orgEtsi}` → 202 `*SealCertificateRequest` (`RequestID`, `Status` PENDING, `ExpiresAt`, `Approvers`); `c.Seal.CertificateRequest(ctx, orgEtsi, requestID)` — `GET /seal/certificate/{orgEtsi}/requests/{requestId}` (`SealRequestStatus`: PENDING | APPROVED | ISSUED + `Certificate` | REJECTED | EXPIRED | FAILED + `Failure`); `c.Seal.WaitForCertificate(ctx, orgEtsi, requestID, *SealWaitOptions{Timeout = 15 мин, Interval = 3 с})` — ISSUED болтол асууж `*SealCertificate` буцаана, 429/503 Retry-After-ийг дагана. Typed алдаа: `ErrSealApproverUnavailable` (409 `SEAL_APPROVER_UNAVAILABLE`), `ErrSealRequestNotFound` (404 `SEAL_REQUEST_NOT_FOUND`) — `*APIError.Is`; `*SealRequestError` (`Outcome` REJECTED / EXPIRED / FAILED / `SealRequestTimeout`). `Certificate`-ийн тайлбар: одоогийн олгогдсон гэрчилгээг буцаана, шинээр олгохгүй.
- **Яагаад:** CA !483 (`6ae854ab`, 2026-11-09) тамганы гэрчилгээний олголтыг байгууллагын ADMIN-ий PIN2 батлалттай болгосон — `POST /seal/certificate/{orgEtsi}` нь 200 + cert-ийн оронд 202 + хүсэлт буцаана (ORG_ONBOARDING §4.3).
- **Хаана:** `seal.go`, `routes.go` (төлөвийн зам discovery-д хараахан алга тул `rpRoutesUndiscovered`), `errors.go`; тест `seal_test.go` (бичлэгт хариу: бүх төгсгөлийн төлөв, 409/404/403/429, Retry-After, timeout, ctx цуцлалт); README §3.10.
- **Шалгасан:** локалд `go vet ./...`, `go test -race ./...`, `GOOS=linux GOARCH=amd64 go build ./...`; GitHub Actions CI.

## v0.24.0 — 2026-11-09

### Added — байгууллагын цахим тамга (e-Seal): `c.Seal` ба `pades.SealPDF`

- **Юу:** `eid.SealService` (`Client.Seal`): `Certificate(ctx, orgEtsi)` — `GET /seal/certificate/{orgEtsi}`; `Seal(ctx, orgEtsi, digest, hash)` — `POST /seal/{orgEtsi}` (`{digest, hashType}`, SHA256/384/512), хариуны ECDSA гарын үсгийг хариуны гэрчилгээгээр digest дээр шалгаж, гэрчилгээ e-Seal профайл (`eid.IsSealCertificate`: KeyUsage = зөвхөн nonRepudiation, EKU-гүй) эсэхийг тулгана. `pades.SealPDF(ctx, sealer, orgEtsi, pdf, SealOptions)` — тамганы cert → `Prepare` (verify хуудасгүй, үл харагдах) → DTBS-ийг SHA-256-аар тамгалуулна → `Complete` (RFC 3161 timestamp ЗААВАЛ, OCSP/CRL, DSS, self-validation) → PAdES-BASELINE-LT; тамгалах хооронд cert солигдвол `SIGNER_INVALID`. `pades.Sealer` интерфейс. `maskPath` нь `/seal/…` замын байгууллагын таних тэмдгийг алдааны текстээс нууна.
- **Яагаад:** RP тамгын RP-API-г түүхий HTTP-ээр дуудаж CMS/PAdES-ээ өөрөө угсардаг байсан, TSA заавал биш байсан (E-SEAL судалгааны G10). Иргэний PDF урсгалтай ижил fail-closed (TSA заавал).
- **Хаана:** `seal.go`, `routes.go`, `client.go`, `errors.go`, `pades/seal.go`; тест `seal_test.go` (CA `dto.SealRequest`/`SealResponse`/`SealCertificateResponse` хэлбэр, DisallowUnknownFields, 403/429), `pades/seal_test.go` (end-to-end B-LT, usage `seal`, cert/түлхүүр/TSA татгалзалт), `contract_test.go` (`TestContractSealDTO`); README §3.10, §7.3, English.
- **Шалгасан:** `go test ./...`, `go vet ./...` (+ `-tags contract`), gofmt, `GOOS=linux GOARCH=amd64 go build ./...`.
- **Үлдсэн:** тамганы гэрчилгээ олгох (`POST /seal/certificate/{orgEtsi}`) — CA-д байгууллагын баталгаажуулалттай (PIN2) олголтын урсгал нэвтэрмэгц.

## v0.23.0 — 2026-11-09

### Docs — v0.22.2 тэмдэглэлийн засвар

- **Юу:** v0.22.2-ын «Яагаад» хэсэг session-ий хариу токены AUTH-ийг `QUALIFIED` гэж зарладаг гэсэн нь буруу тайлбар байсан. Бодит өөрчлөлт: `eid.CertificateLevelOf(c, "ACSP_V2")` токены AUTH гэрчилгээг (EC, `keyEncipherment`-гүй) EKU clientAuth + emailProtection ба үндэсний policy OID `2.16.496.1.101.1.2.8`-ээр таньж `ADVANCED`-ийн оронд `QUALIFIED` буцаана.
- **Хаана:** `CHANGELOG.md` v0.22.2 хэсэг (энэ фрагмент дараагийн release-д орно); код өөрчлөгдөөгүй, шинэ tag гаргахгүй.
- **Шалгасан:** validator код/тесттэй тулгасан.
### Added — certificate-choice device link-д initialCallbackUrl (утсан дээр linked гарын үсэг)

- **Юу:** `CertChoiceOptions.CallbackURL` (зөвхөн `CertificateChoiceDeviceLink`) нь `initialCallbackUrl`-ийг (хоосон бол илгээхгүй) CA руу дамжуулна; `DeviceLinkSession.CallbackURL` дээр түүхий утгыг хадгалж `LinkInput` cert session-д Web2App/App2App холбоос угсрах боломжтой болгосон (өмнө cert зөвхөн QR). `CertificateChoiceByEtsi` callback илгээхгүй. Шинэ: `eid.SessionSecretDigest(sessionSecret) (string, error)`, `eid.VerifySessionSecretDigest(digest, sessionSecret) bool` — callback-ийн `sessionSecretDigest` = BASE64URL-NOPAD(SHA-256(base64-decode(secret))).
- **Яагаад:** Smart-ID v3 linked signing-ийн утсан дээрх буцах зам: утас linked SIGN дууссаны дараа callback-ийг `sessionSecretDigest` + `sessionId`-тэй нээнэ; RP digest-ийг шалгаж callback-ийг баталгаажуулна. CA (ca-eidmongolia-mn) `initialCallbackUrl`-ийг callbackHosts allowlist-ээр шалгана.
- **Хаана:** `certchoice.go`, `types.go` (`DeviceLinkSession.CallbackURL`), `devicelink.go` (`LinkInput`), README §3.3; тест `certchoice_callback_test.go`, `contract_test.go` (`TestContractCertChoiceDTO`).
- **Шалгасан:** `go test ./...`, `go vet ./...`, gofmt, `GOOS=linux GOARCH=amd64 go build ./...`.

## v0.22.2 — 2026-11-06

### Fixed — USB токены AUTH гэрчилгээ QUALIFIED (CA !472-тэй нийцэл)

- **Юу:** `eid.CertificateLevelOf(c, "ACSP_V2")` qcStatements-гүй нэвтрэлтийн гэрчилгээнд KeyUsage `keyEncipherment`
  (утасны P-CITIZEN-AUTH)-аас гадна **EKU clientAuth + emailProtection ба certificatePolicies-д үндэсний OID
  `2.16.496.1.101.1.2.8`** (токены P-CITIZEN-AUTH-TOKEN — EC тул KE үгүй) байвал `QUALIFIED` буцаана; өмнө нь `ADVANCED`.
  Бусад (policy-гүй, emailProtection-гүй) нэвтрэлтийн гэрчилгээ `ADVANCED` хэвээр; гарын үсгийн дүрэм (qcStatements)
  өөрчлөгдөөгүй.
- **Яагаад:** CA !472 (2026-11-06) токены AUTH/SIGN мөрийг `QUALIFIED` болгосон тул session-ий хариу токены AUTH-д
  `certificateLevel: QUALIFIED` зарлана — хуучин дүрмээр SDK «гэрчилгээнээс (ADVANCED) өндөр» гэж татгалздаг байв.
  Өмнө олгосон токены AUTH гэрчилгээ ижил агуулгатай; CA тэдгээрийг `ADVANCED` гэж зарласаар байгаа бөгөөд хариуны бага
  түвшин хүчинтэй (`effectiveLevel`) тул RP-д `ADVANCED` хэвээр.
- **Хаана:** `validator.go` (`CertificateLevelOf`, `isCitizenAuthToken`, `oidNationalPolicy`), README §Validator 3,
  `pades/internal/validate/validate.go` (тайлбар); тест `chain_test.go` (`TestCertificateLevelFromCertificate` — токены
  AUTH fixture: KU DS, EKU clientAuth+emailProtection, үндэсний policy, EC P-256 → QUALIFIED; policy-гүй /
  emailProtection-гүй → ADVANCED). TS SDK 0.40.3-тай ижил дүрэм.
- **Шалгасан:** `go test ./...`, `go vet ./...`, gofmt, `GOOS=linux GOARCH=amd64 go build ./...`.

## v0.22.1 — 2026-11-04

### Security — ObjStm-ийн бүхэл бус offset, `N G obj` гинж, xref offset-оор PDF задлагчийн `fatal error: stack overflow`

- **Юу:** `pades` (`Prepare`, `SuggestPlacement`, `Complete`, `Verify`, `ValidatePDF`) хуурамч PDF-д RP-ийн процессыг
  бүхэлд нь унагаж болдог байв (`fatal error: stack overflow` — recover барихгүй). v0.8.0–v0.22.0 бүгдэд. ~400 KB баримт
  хангалттай. (1) ObjStm-ийн толгойн offset бүхэл бус (`3 2.5`, `1e9`, `[`, `/N`, `(x)`, `true`) эсвэл сөрөг бол задлагч
  0 / `first+off`-оос уншдаг ч `CheckStructure` тэр хосыг алгасдаг байсан — `/First` дээрх гүн `[[[…` шалгагдахгүй.
  (2) Бүхэл offset-той ч `1 0 obj 1 0 obj …` гинжийг гүн гэж тоолдоггүй; xref-ийн offset шууд `[[[…` руу заасан баримтыг
  scanner хардаггүй. (3) `first+off` int64-ээс давахад `CheckStructure` сөрөг индексээр **panic** хийдэг байв —
  `Prepare`/`SuggestPlacement`-д recover байхгүй тул дуудагч goroutine унана.
- **Засвар:** `github.com/gerege-systems/pdf` v0.1.3 → **v0.1.4** (объектын давхарлалт > 1000 → задлалын алдаа, `PDF_INVALID`);
  `CheckStructure` ObjStm-ийн offset-ийг задлагчтай яг ижил тооцно (бүхэл бус → 0, сөрөг/wrap-тай `first+off`; `first+off < 0`
  → `PDF_INVALID`). **Шинэчлэх:** `go get github.com/gerege-systems/eid-mongolia-sdk-go@v0.22.1` — эсвэл ядаж
  `go get github.com/gerege-systems/pdf@v0.1.4` (Go MVS-ээр SDK-ийн хуучин хувилбарт ч задлагчийн засвар очно).
- **Хаана:** `go.mod`/`go.sum`, `pades/internal/validate/nesting.go`, `pades/PRECHECKS.md` (2a); тест
  `pades/internal/validate/objstm_offset_test.go`, `pades/objstm_offset_test.go`. CA !470-д ижил засвар.
- **Шалгасан:** локал PoC (дэд процесс) — өмнө нь 1 GB stack-тай in-process FATAL, одоо `PDF_INVALID`; шинэ тестүүд
  v0.1.3 / хуучин scanner дээр унадаг; `go test ./...`; `TestGolden -update` → golden diff хоосон; Extract replay
  683 PDF × 2 профайл main-тай байт-ижил; `FuzzValidatePDF` 60 s, `FuzzCheckStructure` 30 s; `go vet`, staticcheck,
  gofmt, linux/amd64 build, govulncheck (дуудагдсан олдворгүй); review (opus, xhigh) — blocking алга.

## v0.22.0 — 2026-11-04

### Changed — PDF задлагч `github.com/gerege-systems/pdf` (`replace` хэрэггүй)

- **Юу:** `pades` нь `github.com/digitorus/pdf`-ийн оронд `github.com/gerege-systems/pdf v0.1.3`-ийг импортлоно —
  10-21-ний DoS засвартай fork (`craftzbay/pdf v0.1.3-eid.2`-той код нь байт-ижил), өөрийн module замтай. `go.mod`-оос
  `replace github.com/digitorus/pdf => github.com/craftzbay/pdf v0.1.3-eid.2` хасагдсан. **Танай `go.mod`-д README-ийн хуучин
  `replace` мөр байвал устгана уу** (v0.22.0-аас SDK `digitorus/pdf`-ийг импортлохгүй; үлдээсэн ч build унахгүй). Танай код
  өөрөө `digitorus/pdf` эсвэл `digitorus/pdfsign`-ийг импортолдог бол мөрийг үлдээнэ.
- **Яагаад:** Go хамаарлын `replace`-ийг дамжуулдаггүй — README-ийн мөрийг хуулаагүй RP засваргүй digitorus/pdf v0.1.2
  (хаагдаагүй массив/мөр, ObjStm-ийн мөнхийн давталт) авч байв. Одоо засвар хүн бүрд автоматаар очно. Upstream v0.3.0 руу
  шилжээгүй: ObjStm-ийн filter гинжээр zip-bomb хамгаалалтыг тойрдог, объектын кэш нь том PDF-д heap-ийг 41 → 435 MiB болгодог.
- **Хаана:** `go.mod`/`go.sum`; `pades/*.go`, `pades/internal/{core,validate}/*.go`-ийн импорт; README «Суулгах». pdfsign-ээр
  (зөвхөн тестэд) гарын үсэг зурдаг 4 тест файл upstream `digitorus/pdf`-ийн `*pdf.Reader`-ийг pdfsign-д өгсөөр — production
  код (`go list -deps ./...`) зөвхөн `gerege-systems/pdf`.
- **CI:** `test` job-д `go list -deps ./...`-д `github.com/digitorus/pdf` гарвал улаан (production код upstream-ийг буцааж
  импортлохоос сэргийлнэ).
- **Шалгасан:** `go test ./...`; `TestGolden -update` → `pades/testdata/golden` `git diff` хоосон (40 гаралт байт-ижил); main-тай
  харьцуулсан Extract replay 515 PDF × 2 профайл (1030 мөр) ижил; pdfsig 40/40 valid, qpdf алдаагүй, `openssl cms` 56 CMS;
  `go vet`, staticcheck, gofmt, linux/amd64 build, govulncheck (шинэ олдворгүй); `replace`-гүй хэрэглэгч module build.

## v0.21.1 — 2026-11-04

### Security — ObjStm-ийн zip bomb / гүний хамгаалалтыг тойрох гурван зам хаагдав

- **Юу:** `pades/internal/validate/nesting.go` (`CheckStructure`; `Prepare`, `ValidatePDF`, `Verify`, `Complete`,
  `SuggestPlacement` дууддаг) ба `pades/prepare.go` (`encrypted`) — санах ойн DoS; SDK RP-ийн процесс дотор
  хязгааргүй ажилладаг тул процесс OOM / `fatal error: stack overflow`-оор унах боломжтой. v0.8.0–v0.21.0 бүгдэд.
  1. `CheckStructure` шифрлэлтийг файлын БҮХ түүхий байтаас regex-ээр (`/Encrypt <<` / `/Encrypt N G R`) тодорхойлж,
     таарвал ObjStm-ийн бүх шалгалтыг (32 MiB zip bomb, `/DecodeParms`, лавлагаатай толгой, гүн) алгасдаг байв —
     `% /Encrypt <<` тайлбар, мөр эсвэл stream өгөгдөл хангалттай (~98 KB → 683 MiB).
  2. Scanner ба digitorus `/Filter`-ийг өөрөөр уншдаг байв: `[/FlateDecode /FlateDecode]` (digitorus гинжлэн
     задална), давхар түлхүүр `/Filter /FlateDecode /Filter null` эсвэл `[]` (digitorus сүүлийнхийг түүхийгээр уншина),
     массив доторх лавлагаа `/Filter [6 0 R]` (digitorus resolve хийж задална) — 1.6 KB → 1.69 GB, 507–545 байтаар
     stack overflow.
  3. `encrypted()` нь `/Encrypt`-ийг resolve хийдэг тул AES-128 (V4/AESV2)-д digitorus panic → recover → false болж
     `Prepare` / `SuggestPlacement` шифрлэгдсэн баримтыг `scanSignatures` руу оруулж, тайлсан ObjStm-ийг задалдаг байв
     (CheckStructure зөвхөн ciphertext-ийг харсан) — 262 KB → 1.69 GB.
- **Засвар:** (1) алгасалтыг бүрэн хасав — ObjStm-ийг шифрлэлтээс үл хамааран шалгана; жинхэнэ шифрлэгдсэн баримтын
  ciphertext zlib болж задрахгүй тул хуурамч татгалзалт үүсэхгүй. (2) `/Filter`-ийг digitorus шиг (давхар түлхүүрийн
  сүүлийнх, null / `[]` = түүхий) уншиж, 2+ шүүлтүүр / массив доторх лавлагааг `PDF_INVALID` (`ErrPDFStructure`) болгоно. (3) `encrypted()`
  `Trailer().Keys()`-ээр (resolve хийхгүй), panic бол түүхий байтын шалгалтаар. AES-128 баримтад `Prepare` /
  `SuggestPlacement` одоо `PDF_ENCRYPTED` (өмнө `PDF_INVALID`); шифрлэгдсэн ObjStm-ийн `/DecodeParms` / лавлагаатай
  толгой одоо `PDF_INVALID` (өмнө `PDF_ENCRYPTED`) — ховор, аль аль нь татгалзалт. API, golden гаралт өөрчлөгдөөгүй.
- **Хаана:** `pades/internal/validate/nesting.go`, `pades/prepare.go`; тест `pades/internal/validate/objstm_encrypt_test.go`
  (+ `FuzzCheckStructure`), `pades/encrypt_test.go`; fixture `pades/testdata/encrypted-objstm/` (qpdf 12.4.2
  `--object-streams=generate --encrypt`: AES-256, AES-128, RC4-128, шахаагүй RC4 ObjStm). CA-д (1)(2) ижил засвар.
- **Шалгасан:** шинэ тестүүд хуучин код дээр унасан, засвартай ногоон; шифрлэгдсэн 4 fixture `CheckStructure` nil,
  `ValidatePDF` / `Prepare` / `SuggestPlacement` → `PDF_ENCRYPTED`; `go test ./...` (golden өөрчлөлтгүй),
  `FuzzCheckStructure` 60 + 45 + 45 с, `FuzzValidatePDF` 60 с; gofmt, go vet, staticcheck, `GOOS=linux GOARCH=amd64 go build`,
  govulncheck. Бие даасан review (opus, xhigh) — 3 шат, review-ийн PoC засвартай `PDF_ENCRYPTED` / `PDF_INVALID`.
- **Анхаар:** `pades`-ийг `replace github.com/digitorus/pdf => github.com/craftzbay/pdf v0.1.3-eid.2`-гүй ашиглавал
  digitorus/pdf v0.1.2-ийн DoS засваргүй хэвээр (README «Суулгах»).

## v0.21.0 — 2026-10-26

### Changed (BREAKING) — «Миний QR» шинэ урсгал: иргэний PIN2 гарын үсэгтэй «Миний мэдээлэл» (`c.QR`)

- **Юу:** `c.QR` бүрэн солигдов (хуучин аттрибут / ES256 / JWKS API хасагдсан — хэн ч ашиглаагүй). `ParseQR`
  (`EIDMN-QR1:<token>`, угтваргүй токен татгалзана) → `Start` (`POST /authentication/qr` `{qr, relyingPartyUUID,
  relyingPartyName, nonce}`, nonce өгөөгүй бол base64url(16 байт)) → `Result` / `Check` / `Verify` →
  `*QRPresentation{JWS, Claims, Data, Keys (payload-ийн дараалал), Source, Photo, Signer, SignedAt, SHA256}`.
  `VerifyQRPresentation(ctx, jws, QRExpect, TrustConfig)` — CA гэрээ §6.1-ийн 13 алхам: PS256 (salt 32), header яг
  `alg/typ/x5c`, гинж leaf → (x5c[1] ∪ intermediates) → anchor (± 60 с, QUALIFIED, KU contentCommitment, RSA ≥ 2048,
  issuer SKI), цуцлалт (`Trust.Revocation`, nil бол OCSP, hard-fail), claims, aud/sid/nonce, хугацаа, data-ийн хязгаар.
  Алдаа `*QRError` + `ErrQR*` (§6.2 кодууд); CA-ийн 404 `QR_TOKEN_INVALID`, 410 → `QR_PRESENTATION_GONE`.
  `SessionPresentation` = `{JWS}`; `QRConfig` = `{Issuer}`.
- **Яагаад:** CA гэрээ `myqr-2026-10-26` (owner override: хувилбаржуулалтгүй, хуучныг шууд солино).
- **Хаана:** `qr.go`, `qr_test.go`, `client.go`, `types.go`, README §3.9; `testdata/qr_vectors.json`, `testdata/qrgen`
  устгагдсан. Cross-SDK vector `testdata/myqr_vectors.json` (CA 902e0b4e, SHA-256 `myqrVectorsSHA256`-д pin) 38/38.
- **Шалгасан:** локал тест PKI-аар гэрээ §7.2-ийн 38 verify кейс + parse кейс; mock RP-API: Start (nonce 22, body,
  404/403/409), Result/Check (USER_REFUSED, 410, RUNNING → `QR_PENDING`, aud/nonce зөрөх); `go vet`, `go test -race`,
  staticcheck, govulncheck, linux/amd64 build.

## v0.20.0 — 2026-10-24

### Removed (BREAKING) — гарын үсгийн зураг / байгууллагын тамганы зураг

- **Юу:** v0.16.0–v0.17.0-д нэмэгдсэн зургийн функц бүрэн хасагдав: `pades.Appearance.SignatureImage` / `StampImage`,
  `pades.PdfImage`, `Completed.Images` (бүртгэлийн `images`, 409 `IMAGE_MISMATCH` код), alpha/zlib FDICT шалгалт,
  зурагтай байрлал (220×110 / 240×147.5), APPEARANCE_SPEC / PLACEMENT_SPEC-ийн зургийн хэсгүүд; RP-API-ийн
  `Person.SignatureImage`, `Representation.StampImage` / `StampImageSet`. Харагдах тамга өмнөх QR тамга руу буцна —
  `Prepare` / `Complete`-ийн гаралт v0.15.x-тэй байт-ижил. Эдгээрийг ашиглаж буй код compile хийгдэхгүй — устгана уу.
  «Миний QR» (`c.QR`) хэвээр.
- **Яагаад:** зургийн функцийг бүх системээс (CA, портал, апп, SDK) бүрэн хасах шийдвэр (2026-10-24).
- **Хаана:** #44, #45-ийг revert; golden v10 → `pades-golden-v9` (зурагтай 5 кейс хасагдсан).
- **Шалгасан:** `pades/testdata/golden` нь `pades-golden-v9` tag-тай `git diff` хоосон; `go test ./...`, `go vet`.

## v0.19.0 — 2026-10-23

### Added — «Миний QR»: нэг удаагийн шалгалт `check`; `result`-ийн хүлээлт дуусахад `QR_PENDING`

- **Юу:** `c.QR.Check(ctx, sess, serverPoll)` → `*QRCheck{Complete, Presentation}` — нэг `GET /session/{id}` (анхдагч 1 с), COMPLETE+OK бол JWS/JWKS-ээр шалгасан presentation;
  татгалзсан / CA-ийн TIMEOUT бол SessionFailed. **Зан төлөвийн өөрчлөлт:** `result`-ийн өөрийн хүлээх хугацаа дуусахад
  (CA-ийн session идэвхтэй хэвээр) өмнө нь SessionFailed `TIMEOUT` байсан бол одоо `ErrQRPending` (`*QRError{CodeQRPending}`) — CA-ийн жинхэнэ `TIMEOUT`-оос
  ялгагдана.
- **Яагаад:** demo-ийн кассын хуудас polling хийхэд «иргэн хараахан зөвшөөрөөгүй» ба CA-ийн TIMEOUT ялгагдахгүй байсан
  (demo `session.poll` + `qr.verify`-ээр тойрсон) — SDK gap.
- **Хаана:** QR модуль, тест, README. Release v0.19.0.
- **Шалгасан:** stub CA: RUNNING → `check` RUNNING; COMPLETE → presentation; endResult TIMEOUT → SessionFailed (`result`, `check`);
  RUNNING + хүлээлт дууссан → `QR_PENDING`. Бүх тест, lint/format.

## v0.18.0 — 2026-10-23

### Added — «Миний QR» (биечлэн шалгах): `c.QR` Parse / Start / Result

- **Юу:** `eid.ParseQR` (`EIDMN-QR1:<token>` эсвэл токен), `c.QR.Start` → `POST /authentication/qr` (`qr`, `attributes`,
  ACSP_V2 rpChallenge 32 байт, `nonce`?) → `QRSession{SessionID, VC, Nonce, Attributes, ExpiresAt}` (JSON-оор хадгална),
  `c.QR.Result` → long-poll + CA-ийн presentation JWS (ES256) шалгалт: JWKS (`Config.QR.JWKSURL`, анхдагч
  `https://ca.eidmongolia.mn/.well-known/eid-jwks.json`, 1 ц кэш, танихгүй kid → ≥30 с-ийн зайтай дахин татна, RP secret
  илгээхгүй), iss / aud (RP UUID) / sid / nonce / iat (+60 с, −10 мин) / exp, attrs ∪ unavailable = хүссэн яг, аттрибут
  бүрийн төрөл → `QRPresentation{Subject, Attrs (typed), Unavailable}`. `VerifyQRPresentation` (сүлжээгүй),
  `QR.Verify`. Алдаа: `*QRError` + `ErrQRFormatInvalid / ErrQRAttributesInvalid / ErrQRPresentationInvalid /
  ErrQRJWKSUnavailable`, 404 `*APIError` → `errors.Is(err, ErrQRTokenInvalid)`; татгалзал `*SessionFailedError`.
  `SessionResult.Presentation`. `routeAuthQR` — `rpRoutes` (live discovery-д бий, CA !419).
- **Яагаад:** CA гэрээ «Миний QR» v1 (2026-10-23) — RP SDK тал.
- **Хаана:** `qr.go`, `qr_test.go`, `testdata/qr_vectors.json` (TS / .NET SDK-д ижил cross-SDK vector), `client.go`,
  `session.go`, `types.go`, `errors.go`, `routes.go`, README §3.9.
- **Шалгасан:** `go test -race ./...`, `go vet`, staticcheck v0.8.2, `GOOS=linux go build`; vector 11 parse + 30 verify
  (5 зөв, 25 татгалзах) Go/TS/.NET гурвуулаа давсан; stub CA: body, nonce=rpChallenge, JWKS кэш + kid rotation, 404
  QR_TOKEN_INVALID, USER_REFUSED, aud/attr/nonce зөрөх, TIMEOUT, JWKS алга/http.

## v0.17.0 — 2026-10-23

### Added — `Person.SignatureImage`, `Representation.StampImage` (RP-API зураг)

- **Юу:** `c.Person.SignatureImage(ctx, personEtsi)` → `GET /person/etsi/{personEtsi}/signature-image`
  (`*eid.Image{PNG, SHA256, Width, Height, UpdatedAt, PDFImage}`; 404 → `(nil, nil)`; 403 → `*ForbiddenError`).
  `Representation.StampImageSet`, `Representation.StampImage *eid.Image` (SIGN эрхтэй RP-д). `eid.PDFImage` — CA-ийн
  «PDF зураг»; `pades.PDFImage` нь одоо түүний alias (`type PDFImage = eid.PDFImage`, талбар/JSON хэвээр) тул
  `img.PDFImage`-ийг `pades.Appearance.SignatureImage` / `StampImage`-д шууд өгнө. Route гэрээнд
  (`rpRoutes`) нэмэгдэв.
- **Яагаад:** demo/портал зургийг SDK-гүйгээр гараар татаж байсан (SDK gap); CA docs/SIGNATURE_IMAGES.md-ийн хэлбэр.
- **Хаана:** `person.go`, `types.go`, `routes.go`, `pades/prepare.go`, `images_test.go`, README §3.6, §7.1.
- **Шалгасан:** `go test -race ./...` (stub: 200 задаргаа, 404 → nil, 403; representations stampImage), `go vet`,
  staticcheck, `GOOS=linux go build`, contract (live discovery-д `signature-image` зам бий).

## v0.16.0 — 2026-10-23

### Added — signature / organization-stamp images in the visible stamp (APPEARANCE_SPEC §6, golden v10)

- **Юу:** `pades.Appearance.SignatureImage`, `StampImage` (`*pades.PDFImage{Width, Height, Color, Alpha, SHA256}` — CA-ийн
  «PDF зураг»: нэг өнгө + 8 бит alpha, zlib-ийг SDK байтаар нь /SMask болгон бичнэ, runtime шахалт үгүй). Зураг widget-ийн
  `/AP /N` form дотор (A2: гарын үсэг дээд зурваст голлуулсан; B1: гарын үсэг зүүн тийш, тамга баруун дээд буланд
  хайрцгаас 29.5 pt дээш гарч бусдыг дарна). `Width = Height = 0` → анхдагч хэмжээ (220×64 / 220×110 / 240×147.5) Prepare
  ба `SuggestPlacement`-д. Validator зургийн объектуудыг PDF-ээс уншсан өнгө/хэмжээ/alpha-аар дахин үүсгэж байт-түвшинд
  тулгана. `Completed.Images` → `Registration` → `PDFSignatureRegistration.Images` (`images: [{kind, sha256}]`).
- **Яагаад:** тусдаа `/Stamp` annotation-ийг Adobe «Annotations Created», pyHanko `OTHER` гэж үздэг; form дотор бол
  өмнөх гарын үсэг «not modified» / `FORM_FILLING` хэвээр.
- **Хаана:** `pades/internal/core/appearance.go`, `core/signature.go`, `internal/validate/appearance.go`,
  `pades/prepare.go`, `suggest.go`, `state.go`, `complete.go`, `register.go`, `pdfregister.go`; spec
  APPEARANCE_SPEC §6, PLACEMENT_SPEC §6c, PROFILE §2; golden v10 (`img-*` 7 кейс, `http/48…52`).
- **Шалгасан:** `go test -race ./...` (v9-ийн бүх golden байт-ижил), validator халдлага 12 (`TestOwnVisibleSignatureImages`),
  оролтын шалгалт 12 (`TestAppearanceImageInput`), pyHanko 0.38 (62 гарын үсэг OK; `img-second` sig1 `FORM_FILLING`),
  qpdf (pikepdf 12.4) асуудалгүй, рендер: PDFKit, pdfium, pdf.js, MuPDF.
- **`eid.CodeImageMismatch` (`IMAGE_MISMATCH`, 409)** `PDFRegisterErrorCodes`-д (`CodePriorMismatch`-ийн ард) — CA
  `images`-ийг одоогийн хадгалсан зурагтай тулгана (CA прод f604ed2b; discovery `registerErrorCodes`).
- **alpha FDICT** — FLG-ийн FDICT бит тавигдсан alpha (DICTID = 1 ч) `REQUEST_INVALID` (`compress/zlib` DICTID 1-ийг
  зөвшөөрдөг байсан — спектэй зөрж байв; тест `alpha FDICT 1`).
- **TestGolden зургийг manifest-ээс авна** (`-update`-ээс бусад үед) — `compress/zlib`-ийн гаралт Go 1.27-д өөрчлөгдсөн тул
  `testImage`-ээс дахин шахсан alpha v10-ийн байттай зөрж байв (CI `test (stable)`); Go 1.26.4 ба 1.27.3 дээр ногоон.
- **Үлдсэн:** Adobe гар шалгалт.

## v0.15.2 — 2026-10-21

### Security — pades: ObjStm `/N` нь stream-ээс их үед тасралтгүй скан

- **Юу:** PDF fork-ийг `github.com/craftzbay/pdf v0.1.3-eid.2` болгов: ObjStm-ийн `/N` нь stream-д байгаа объектоос их бол
  stream-ийн төгсгөлд зогсоно (өмнө нь `/N` удаа хоосон эргэж CPU зарцуулдаг байв). `pades` ашигладаг апп өөрийн
  `go.mod`-ийн `replace` мөрийг `v0.1.3-eid.2` болгоно (README «Суулгах»).
- **Хаана:** `go.mod`, `go.sum`, `README.md`, `pades/internal/validate/lexer_loop_test.go` (+1 кейс).
- **Шалгасан:** шинэ кейс eid.1 дээр гацаж унасан, eid.2 дээр хурдан; `go test ./...` ногоон.

## v0.15.1 — 2026-10-21

### Security — pades: PDF lexer-ийн хаагдаагүй массив/мөр дээрх мөнхийн давталт

- **Юу:** `github.com/digitorus/pdf` v0.1.2-ийг `github.com/craftzbay/pdf v0.1.3-eid.1` (`replace`) fork-оор солив: массив
  дотор `endobj`, мөн ObjStm/контент stream-ийн төгсгөлд хаагдаагүй массив, hex мөр, literal мөр нь `PDF_INVALID`
  болно; ObjStm `/Extends` гогцоо зогсоно. Өмнө нь `Prepare`/`Verify`/`ValidatePDF` ийм оролт дээр буцахгүй, санах ой
  хязгааргүй өсдөг байв.
- **Анхаар:** Go хамаарлын `replace`-ийг дамжуулдаггүй — `pades` ашигладаг апп өөрийн `go.mod`-д ижил `replace` мөрийг
  нэмнэ (README «Суулгах»).
- **Хаана:** `go.mod`, `go.sum`, `README.md`; регресс тест `pades/internal/validate/lexer_loop_test.go`.
- **Шалгасан:** шинэ тест v0.1.2 дээр 3 кейс гацаж унасан, fork дээр бүгд хурдан `ErrNotPDF`; `go test ./...` ногоон,
  `go vet`, `GOOS=linux go build`.

## v0.15.0 — 2026-10-21

### Tests — golden v8: verify page chain with non-zero object generations

- **Юу:** PLACEMENT_SPEC §1a-д «Object generations» дүрэм: `N G R` нь зөвхөн xref-ийн `G` generation-тэй бичлэгт
  шийдэгдэнэ; docId-ийн хайлт xref-ийг объектын дугаараар гүйж объект бүрийг **xref-д бичигдсэн generation**-оор уншина
  (0 гэж таамаглахгүй). Go reference аль хэдийн ингэдэг (`docIDFromPage` — `x.Ptr()`), кодын өөрчлөлтгүй.
- **Яагаад:** Swift SDK docId-ийг verify хуудасны Link-ээс generation 0-оор уншдаг байсан (Kotlin бодит generation) —
  gen ≠ 0 PDF дээр SDK-ууд өөр docId/хуудас сонгож байт-ижил гаралт эвдэрнэ.
- **Хаана:** `pades/PLACEMENT_SPEC.md` §1a; golden v8 — `input/verify-gen1.pdf` (verify хуудас `6 1 obj`, Link `7 1 obj`,
  URI action `8 2 obj`, revision 1-д free (next gen 1/1/2) — pyHanko strict xref; `pades/internal/core/placement_test.go` `verifyGen1Input`), кейс `verify-gen1`,
  `page0-verify-gen1`, `page-explicit-verify-gen1`, `http/38…40`.
- **Шалгасан:** `TestGolden -update` → v7-ийн бүх кейс/гаралт/HTTP fixture байт-ижил (manifest-д зөвхөн нэмэгдсэн);
  `page0-verify-gen1` docId = хуудаснаас, page 1; `page-explicit-verify-gen1` гаралт `6 1 obj`-ийг дахин бичсэн;
  `qpdf --check`, `ci/pyhanko_check.py` (47 гарын үсэг OK); `go test ./...`; `GOOS=linux GOARCH=amd64 go build ./...`.

### Added — `PrepareOptions.VerifyPagePosition` ("last" | "first"), golden v9

- **Юу:** баталгаажуулалтын (QR) хуудсыг баримтын ЭХЭНД (1-р хуудас) нэмэх сонголт: `VerifyPagePosition`
  (`VerifyPageLast` анхдагч / `VerifyPageFirst`, JSON `verifyPagePosition`). "first" үед хуудас үндсэн `/Pages`-ийн
  `/Kids`-ийн эхэнд орно (`core.InsertVerifyPage`); бусад бүх байт "last"-тай ижил. Үл мэдэгдэх утга → `REQUEST_INVALID`.
  `Appearance.Page`, `SuggestPlacement`, `Placement.Page` нь үргэлж ОРОЛТЫН баримтын хуудсаар (нэмэгдсэн хуудсыг
  тоолохгүй) — SDK дотроо +1 болгож зурна. Хуудас нэмэгдэхгүй үед (гарын үсэгтэй баримт, `VerifyPage` false) нөлөөгүй.
- **Яагаад:** хэрэглэгч гарын үсэгтэй баримтыг нээмэгц шалгах QR-ийг эхэнд харахыг хүссэн (портал/desktop-д сонголт).
- **Хаана:** `pades/prepare.go`, `pades/internal/core/vpage.go`, `pades/PAGE_SPEC.md` §8a, `pades/PLACEMENT_SPEC.md` §1b,
  `pades/verifypos_test.go`, golden v9 (`vpfirst-*` 8 кейс, `http/41…47`).
- **Шалгасан:** `TestVerifyPagePosition` (1-р хуудас = verify, widget оролтын хуудас+1 дээр, placement first = last,
  page > оролтын тоо → REQUEST_INVALID, буруу утга, хуудасгүй үед нөлөөгүй); `TestGolden -update` → v8-ийн бүх кейс/гаралт/
  HTTP байт-ижил (manifest-д зөвхөн нэмэгдсэн, 2 удаа ажиллуулахад ижил); `qpdf --check`; `ci/pyhanko_check.py` (56
  гарын үсэг OK); `go test ./...`; `GOOS=linux GOARCH=amd64 go build ./...`. TS/Swift/Kotlin-д урьдчилж ажиллуулахад
  vpfirst кейсүүд байт-ижил.

## v0.14.0 — 2026-10-21

### Added — `Appearance.Exact` + `pades.SuggestPlacement` (golden v7)

- **Юу:** `Appearance.Exact` (json `exact`) — иргэний өөрөө сонгосон байрлал: тэмдгийг хэзээ ч шилжүүлэхгүй, яг
  `Page/X/Y/Width/Height`-д зурна; хуудаснаас гарвал `REQUEST_INVALID`; хуудсыг уншиж `Placement.Status` = `requested`
  | `overlap` (агуулгатай давхцвал) | `unscanned`. `pades.SuggestPlacement(pdf, Appearance) (Suggestion, error)` — Prepare-ийн
  байршлын алгоритмыг гарын үсэггүй ажиллуулж шийдэгдсэн хуудас, байрлал, статус, тухайн хуудасны ба бүх хуудасны
  харагдах хэмжээ (`Pages[]`), `PageCount`-ийг буцаана. `Exact: false` (анхдагч) өмнөхтэй байт-ижил.
- **Яагаад:** портал ба eid-desktop иргэнд PDF-ийг урьдчилан харуулж тэмдгийг хаана тавихыг өөрөө сонгуулна — хэрэглэгчийн
  сонгосон байрлалыг авто-шилжүүлэх нь буруу; UI анхдагч байрлал, хуудасны хэмжээг SDK-аас авах хэрэгтэй.
- **Хаана:** `pades/prepare.go`, `pades/suggest.go`, `pades/internal/core/{placement,suggest,signature,appearance}.go`;
  PLACEMENT_SPEC §6a/§6b/§8, APPEARANCE_SPEC §1, README §7.1; golden v7 (`manifest.json`: visible кейс бүрд
  `expect.suggestion`, 5 шинэ кейс, `http/33`, `http/35…37`).
- **Шалгасан:** `TestGolden -update` → v6-ийн бүх кейс, гаралт, HTTP fixture байт-ижил (manifest-д зөвхөн нэмэгдсэн);
  `exact-free` / `exact-page0-after-verify`-ийн `preparedSha256` = `table-bottom-visible` / `page0-after-verify`;
  кейс бүрд SuggestPlacement = Prepared.Placement (`page0-two-verify`-ээс бусад, §6b); `TestSuggestPlacementErrors`;
  `go test ./...` arm64 + `GOARCH=amd64`; `GOOS=linux GOARCH=amd64 go build ./...`.

## v0.13.1 — 2026-10-20

### Docs — CA !403 (b040b463) нийцэл

- **Юу:** токен олголт / dryRun — RP-д зөвхөн `TOKEN_ISSUE` эрх (SIGN биш); `ACCOUNT_DELETE_PENDING` эхлэл ба preview-д
  push-ээс өмнө 409 (өмнө зөвхөн үр дүнгийн шатанд) — token start/preview-ийн алдааны жагсаалтад нэмэв; `claimedRole`
  mn ба en хоёуланг CA хүлээн авна; RP нэр ≤ 120 **тэмдэгт** (байт биш, CA тэмдэгтээр таслана).
- **Яагаад:** CA !403 прод дээр (`ca.eidmongolia.mn`) — бодлого өөрчлөгдсөн. Кодын зан өөрчлөгдөөгүй (SDK-д discovery
  `registration` блокийн төрөл байхгүй тул `registration.paused` нэмэх зүйлгүй).
- **Шалгасан:** CA `origin/main` b040b463-ийн `tokencert.go`, `store.go` (`displayNameMaxRunes`), `pades_register.go`.

## v0.13.0 — 2026-10-20

### Fixed — SDK аудитын кодын алдаанууд (TS / .NET / Swift / Kotlin-той нийцүүлэв)

**Юу ба яагаад.**
- `Session.WaitForResult` 150 с-т таслахаа болив (CA auth 300 с, sign 600 с — иргэн 150 с-ээс хойш баталбал RUNNING
  буцаж validator унадаг байв). `MaxWait` өгөөгүй бол: `WaitOptions.ExpiresAt` (шинэ; start хариуны `ExpiresAt`) +
  `WaitGrace` (15 с) → discovery `sessionTtl` (max(auth, sign)) + 15 с → `DefaultMaxWait` (150 → **600 с**). `MaxWait`
  өгвөл түүнийг л дагана; long-poll хэвээр. Хугацаа өнгөрсөн `ExpiresAt`-д ч нэг poll хийнэ (CA-ийн TIMEOUT-ийг авна).
- Токены кодын тогтмолууд: `CodeTokenIssuancePending`, `CodeKYCIncomplete`, `CodeNoActiveDevice`, `CodeCSRKeyReused`,
  `CodeCSRInvalid`, `CodeCSRKeyUnsupported`, `CodeCSRSignatureInvalid`, `CodeCSRKeysIdentical`, `CodeIssuanceFailed`,
  `CodeResultExpired`, session-ий `CodeCSRDigestMismatch` / `CodeSignerCertChanged` / `CodeIssuanceError` /
  `CodeRegistryFailed`, токеноор нэвтрэлтийн `CodeRPRequired` / `CodeChallengeExpired` / `CodeChallengeUsed` /
  `CodeCertInvalid` / `CodeCertNotActive`; бүгдийг `TokenErrorCodes`-д (CA `tokencert.go`, `token_auth.go`).
- `pades.Complete`: RSASSA-PSS гарын үсэг → `SIGNATURE_INVALID` (өмнө `REQUEST_INVALID`; бусад 4 SDK, CA-ийн бүртгэлийн
  кодтой ижил). Мессеж («PKCS#1 v1.5 шаардлагатай») хэвээр.
- `pades.Registration`: `Medium` "" бол `SessionID`-аас (phone ⇔ sessionID — CA-ийн дүрэм; өмнө хоосноор илгээгдэж
  CA 400 буцаадаг байв); phone + SessionID "" / token + SessionID / үл мэдэгдэх medium → `REQUEST_INVALID`.
- `pades.Completed.ClaimedRole` (шинэ); `Registration` нь claimedRole-той гарын үсэгт `OnBehalfOf` хоосон бол
  `REQUEST_INVALID` (өмнө CA дараа нь татгалздаг байв).
- `TokenService` godoc: олголтод зөвхөн `TOKEN_ISSUE` эрх («TOKEN_ISSUE + SIGN» биш).

**Хаана.** `session.go`, `auth.go` (`fetchSessionTTL`), `token.go`, `pades/complete.go`, `pades/register.go`, README.

**Хэрхэн шалгасан.** `TestWaitDeadline` (discovery / ExpiresAt / өнгөрсөн ExpiresAt / MaxWait / хуучин CA / 503),
`TestSession_PollAndWait`, `TestRegistrationAndPSS`, `TestRegistrationMediumAndRole`; `gofmt -l`, `go vet ./...`,
`go test ./...`, `GOOS=linux go build ./...`.
### Docs — README/godoc ↔ код ↔ CA аудит (зөвхөн баримт)

**Юу.** README-ийн жишээ, хязгаар, алдааны код, godoc-ийг v0.12.0-ийн код, CA (`origin/main`), амьд `/.well-known/eid`,
`/mobile/app-config`-той тулгаж зөрүүг засав. Кодын зан өөрчлөгдөөгүй.

- `go get …@v0.4.0` → `@v0.12.0` (v0.4.0-д Share/ValidatePDF/PreviewCertificate байхгүй тул жишээ хөрвөхгүй байв).
- Share квот цагт 300 / өдөрт 3000 (өмнө 30/200); `ShareInfo.Enabled` туг биш — 503 `MAIL_UNAVAILABLE`/`VALIDATOR_UNAVAILABLE`.
- §4 алхам 1: `State != COMPLETE` → `*ValidationError`, `EndResult != OK` → `*SessionFailedError`.
- §7.1 `Page 0` = eID verify хуудас БИШ сүүлийн хуудас (v0.12.0, PLACEMENT_SPEC §1a); golden tag `pades-golden-v6` (v4 tag байхгүй).
- `Complete`-ийн давхарлалтын алдаа `STATE_INVALID`; ValidatePDF жишээнд `CodeRequestInvalid`; `RPName` ≤ 120 **байт**.
- Товчны CDN `@0.26.0` (0.15.4-д 429/503 Retry-After тоолуур байхгүй); status `PENDING`-ийн `vc`/`expiresIn`;
  аппын доод хувилбар iOS ≥ 2.2.8 / Android ≥ 91 (10-20); §3.7/§3.8 дараалал; English хэсгийн хамаарал.
- §3.2 / §3.7 жишээний `:=` давхар зарлалт засав (токены жишээ: оролт → preview → issue → result дараалал).
- godoc: `ShareInfo.Enabled`, share.go толгой, `Client` (Share/ShareInfo нь method), `ValidateCertificateChoice`
  (`SkipKeyUsageCheck`), `NationalRootCAPEM` (завсрын CA суусан), `Credentials.RPName`, `pades` package жишээ (`ValidatePDF`).

**Хэрхэн шалгасан.** README-ийн ```go блок бүрийг typed stub-тай боож `go build -gcflags=-e` (v0.12.0 replace) — үлдсэн нь
§3.4-ийн өмнөх хэсгээс `signer`/`dtbs` авдаг fragment л; `gofmt -l`, `go vet ./...`, `go test ./...`.

**Үлдсэн (код — энэ PR-д биш).** `WaitForResult` `DefaultMaxWait` 150 с < CA sign TTL 600 с; `CodeTokenIssuancePending`
тогтмол алга. CHANGELOG.md-ийн v0.11.0 «`signature.go` (`Visible.Avoid`)» (→ `appearance.go`) нэгтгэлийн үед засна.

## v0.12.0 — 2026-10-19

### Changed — `Appearance.Page` 0 = eID verify хуудас БИШ сүүлийн хуудас (golden v6)

- **Юу:** `page` 0 / байхгүй үед оролтын хуудсуудыг сүүлээс нь шалгаж, өмнөх revision-уудын нэмсэн eID verify хуудсуудыг
  алгасна (энэ Prepare-ийн нэмэх verify хуудас аль хэдийн тооцогддоггүйтэй адил). Verify хуудас = `/Annots`-д
  `/Subtype /Link`, `/A << /S /URI /URI (https://ca.eidmongolia.mn/verify/<docId>) >>` (энэ баримтын docId-тай байт-ижил)
  annotation-тай хуудас — бичвэрээр таахгүй; эргэлзээтэй (өөр docId, `/rev` дагавар) бол агуулгын хуудас. Тодорхой
  дугаар (1…N) хэвээр. `core.DefaultStampPage`. PLACEMENT_SPEC §1a, APPEARANCE_SPEC §1.
- **Яагаад:** портал хоёр дахь гарын үсэгт `page: 0` дамжуулдаг — тэмдэг эхний гарын үсгийн verify хуудсан дээр бууж
  байв (TS 0.25.0, «ТЕСТ гэрээ - eID Word-signed.pdf»: page 3 = verify).
- **Хаана:** `pades/prepare.go` (`visibleSpec`), `pades/internal/core/appearance.go`, spec-үүд; golden v6
  (`manifest.json` + 5 кейс, `input/two-verify.pdf`, `input/fake-verify.pdf`, `http/28…32`), `TestDefaultStampPage`.
- **Шалгасан:** `TestGolden -update` → v5-ийн 23 кейс, гаралт, HTTP fixture байт-ижил (зөвхөн нэмэгдсэн);
  `go test ./...` arm64 + `GOARCH=amd64`.

## v0.11.0 — 2026-10-19

### Changed — `pades`: the visible stamp avoids existing page content (PLACEMENT_SPEC.md)

- **What:** `Appearance.X/Y` is now the preferred spot. Before writing the widget, the target page is scanned
  (content stream text/paths/images/forms/inline images + annotation `/Rect`s, no rendering, no font files) and, when
  the requested rect (+4 pt) overlaps something, the stamp moves to the first free candidate: mirrored column at the
  same height (bottom-right → bottom-left), then up the requested column in 12 pt steps, then up the mirrored column.
  Nothing free → requested spot. New `Prepared.Placement` (`page, x, y, width, height, status`:
  `requested | moved | overlap | unscanned`).
- **Why:** prod 2026-10-19 — on a LibreOffice-converted Word contract the stamp covered the last-page footer.
- **Where:** `pades/internal/core/occupancy.go` (scanner), `placement.go` (candidates), `signature.go`
  (`Visible.Avoid`, `Prepared.Placement`), `pades/prepare.go`, spec `pades/PLACEMENT_SPEC.md`, APPEARANCE_SPEC §1,
  README §7.1. Golden v5: 6 new cases (`libreoffice-contract-visible`, `…-second`, `table-bottom-visible`,
  `rotated90-footer-visible`, `quartz-pdf13-visible-third`, `full-page-visible`), `expect.placement` on all visible
  cases; scanner vectors `pades/testdata/golden/placement/`. CI fuzz job also runs `FuzzOccupancy`.
- **Verified:** all v3/v4 golden outputs byte-identical (only `expect.placement: requested` added to the manifest);
  `go test -race ./...`, `go vet`, `gofmt`, staticcheck, govulncheck, `FuzzOccupancy` 60 s locally; before/after
  renders with pdftoppm.
- **Remaining:** TS / Swift / Kotlin / .NET ports (byte-identical to golden v5) and the `pades-golden-v5` tag at
  release.
### Fixed — `pades` placement: saturating float → int (`SatInt`); PLACEMENT_SPEC port traps + 8 vectors

- **Юу:** `/W` CID, `/FirstChar`, quantise, `Round100`-ийн float → int нь `core.SatInt` (NaN → 0, хүрээнээс гарсан /
  ±Inf → MinInt64 / MaxInt64). PLACEMENT_SPEC: §2 saturating дүрэм; §3.1 zlib — тасархай (deflate эсвэл Adler-32 дутуу),
  буруу Adler-32 → unscannable, Adler-ийн дараах байт үл тоогдоно, FDICT DICTID = 1 зөвшөөрөгдөнө (бусад → unscannable),
  truncation илрүүлдэггүй decoder (.NET `ZLibStream`) дангаараа нийцгүй; §3.4 font cache = агуулж буй indirect объект
  (шууд бичигдсэн хоёр фонт нэг мөр). `placement/vectors.json`-д 8 vector: `zlib-trailing`, `zlib-truncated-data`,
  `zlib-no-adler`, `zlib-bad-adler`, `zlib-fdict-empty`, `zlib-fdict-other`, `fonts-direct`, `int-saturate`.
- **Яагаад:** Go-гийн `int(f)` хүрээнээс гарсан утгад платформоос хамаардаг — `/W [0 1e20 100]` arm64 дээр бүх CID-д
  100, amd64 дээр юу ч оноохгүй (`/DW` 1000) байсан тул эталон өөрөө Linux ба Mac дээр өөр box гаргадаг байв. Бусад
  заалтууд TS/.NET/native port-уудад гарсан зангууд.
- **Хаана:** `pades/internal/core/{occupancy.go,appearance.go,placement_test.go}`, `pades/PLACEMENT_SPEC.md`,
  `pades/testdata/golden/placement/{vectors.json,input/*.pdf}`.
- **Шалгасан:** `-update-placement` → өмнөх 21 vector байт-ижил, шинэ 8; `TestGolden -update` → golden v5 өөрчлөгдөөгүй;
  `go test ./pades/...` arm64 ба `GOARCH=amd64` (Rosetta) хоёуланд; `TestSatInt`.

## v0.10.0 — 2026-10-19

### Changed — `eidlogin`: хугацаа CA-ийн session-оос урт байхгүй; `Auth.SessionTTL` (discovery `sessionTtl`)

- **Юу:** `c.Auth.SessionTTL(ctx)` — discovery `/.well-known/eid`-ийн `sessionTtl` (`Auth`, `Sign`; хуучин CA-д 0).
  `eidlogin`: start-ийн `expiresIn`, cookie `Max-Age`, store-ийн хугацаа = QR/Web2App-д min(`Config.TTL`, CA-ийн
  `expiresAt` − одоо); push-д (бодит ба decoy ижил) min(`Config.TTL`, discovery `sessionTtl.auth`, 10 мин кэш). Хуучин
  CA-д бодит push-ийн `expiresAt`-аас ажигласан утгыг decoy авна. `Config.TTL`-ийн анхдагч (2 мин) хэвээр.
- **Яагаад:** RP `TTL`-ийг CA-ийнхаас урт тохируулбал иргэн CA дууссан session-ийг хүлээж үлддэг; decoy-д CA хариу
  байхгүй тул CA-ийн `expiresAt`-аар таслах нь бодит/decoy push-ийн хугацааг ялгаж (бүртгэлтэй эсэхийн oracle) болох байв.
- **Хаана:** `auth.go` (`SessionTTL`), `eidlogin/eidlogin.go` (`authTTL`, `observeAuthTTL`, `begin`/`save`/`startDecoy`),
  README (eidlogin §хугацаа, `ExpiresAt`), `portal_gaps_test.go` (`TestAuthSessionTTL`), `eidlogin/security_test.go`
  (`TestPushTTLFromDiscovery`, `TestPushTTLObservedWithoutDiscovery`, `TestQRTTLCappedByCAExpiresAt`).
- **Шалгасан:** `gofmt`, `go vet`, `go test ./...` (eidlogin 3 удаа), `GOOS=linux go build`.
- **Үлдсэн:** CA discovery-д `sessionTtl` (CA MR) deploy болтол push нь ажигласан утгаар (±1 с) ажиллана.
### Added — `TokenCertInput.AppTransaction`, `CodeAppAttestationInvalid`

- **Юу:** `POST /token/certificate`-д заавал биш `appTransaction` (StoreKit 2 AppTransaction JWS, ≤ 16 KiB;
  `json:"appTransaction,omitempty"`). `MaxAppTransactionBytes`-аас их бол илгээхгүй — `ErrAppTransactionTooLarge`.
  400 `CodeAppAttestationInvalid` (`APP_ATTESTATION_INVALID`) тогтмол. Discovery `TokenCertInfo.AppTransaction`
  (`"optional"`; хуучин CA-д `""`).
- **Яагаад:** CA (MR !390) macOS App Store build-ийн апп баталгааг токены олголтод нэмсэн; SDK-ийн хүсэлтийн бүтэц
  талбаргүй байсан тул портал дамжуулж чадахгүй байв.
- **Хаана:** `token.go`, README §3.7, `portal_gaps_test.go` (`TestTokenCertificateAppTransaction`,
  `TestTokenCertificateInfo`), `contract_test.go` (`TestContractTokenCertificate` — `appTransaction: "optional"`).
- **Шалгасан:** `gofmt`, `go vet`, `go test ./...`, `go test -tags contract -run ContractTokenCertificate` (live
  discovery), `GOOS=linux go build`.
### Added — `Token.PreviewCertificate` (dryRun), `TokenCertInfo.DryRun`

- **Юу:** `c.Token.PreviewCertificate(ctx, in)` — `POST /token/certificate` ижил бие + `"dryRun": true` →
  `*TokenCertPreview{Supersedes}`; алдаа `IssueCertificate`-тэй ижил (`*APIError`, `TokenLimitOf` …); хариунд
  `dryRun: true` алга бол `*ValidationError`. Оролтын шалгалт/бие угсралт нэг `certRequest`-д. Discovery `TokenCertInfo.DryRun`.
- **Яагаад:** `Supersedes` бодит эхлэлийн хариунд ирэх үед PIN2 push явсан байдаг; RP push-ээс өмнө иргэнд анхааруулах
  хэрэгтэй (CA MR feat/token-cert-dryrun).
- **Хаана:** `token.go`, README §3.7, `portal_gaps_test.go` (`TestTokenCertificatePreview`), `contract_test.go`
  (live discovery-д `tokenCertificate.dryRun: true` — CA d3e071f7 прод).
- **Шалгасан:** `gofmt`, `go vet`, `go test ./...`, contract тест live discovery-д.
### Added — `TokenCertStart.Supersedes`, `TokenCertInfo.PersonalAutoSupersede`

- **Юу:** `IssueCertificate`-ийн хариунд `Supersedes []TokenSupersede{TokenSerial}` — хувийн хязгаар хүрсэн үед олголт
  амжилттай болоход superseded (4)-оор цуцлагдах өмнөх хувийн токенууд (бусад үед nil). Discovery
  `TokenCertInfo.PersonalAutoSupersede` (хуучин CA-д false). 409 `TOKEN_LIMIT_REACHED` `kind=PERSONAL` одоо зөвхөн `limit=0`.
- **Яагаад:** CA !392 (прод b09b755e) хувийн токены автомат солилт; RP PIN2-оос өмнө иргэнд анхааруулах ёстой.
- **Хаана:** `token.go`, README §3.7, `portal_gaps_test.go`, `contract_test.go` (`personalAutoSupersede: true`).
- **Шалгасан:** `gofmt`, `go vet`, `go test ./...`, contract тест live discovery-д.

## v0.9.0 — 2026-10-19

### Added — `PersonCertificate.TokenSerial`

- **Юу:** `c.Person.Certificates`-ийн `KeyMedium == "TOKEN"` мөрөнд гэрчилгээ олгогдсон USB токены серийн дугаар
  (`json:"tokenSerial,omitempty"`; CA `GET /v3/certificates/etsi/{personEtsi}`, 2026-10-19). MOBILE/HSM болон хуучин CA-д `""`.
- **Яагаад:** нэг токены AUTH + SIGN-ийг байгууллага + олгосон цагаар таамаглахгүй, токеноор нь бүлэглэх.
- **Хаана:** `person.go`, README §3.6, `share_test.go` (`TestPersonCertificateTokenSerial`).
- **Шалгасан:** `gofmt`, `go vet`, `go test ./...`.

## v0.8.0 — 2026-10-19

### Fixed — `pades`: trailer-ийн шууд `/Encrypt << … >>` толь `PDF_ENCRYPTED`

- **Юу:** digitorus баримтыг нээж чадахгүй үед (ж: AES-256, буруу /U) хэрэглэдэг байт-regex нь зөвхөн `/Encrypt N G R`
  лавлагааг таньдаг байсан тул шууд толь (`/Encrypt << … >>`, `/Encrypt<<`)-той баримт `PDF_INVALID` болдог байв —
  одоо `PDF_ENCRYPTED`. Regex `/Encrypt(?:\s+\d+\s+\d+\s+R|\s*<<)` (CA !382-тэй ижил); `/EncryptMetadata` тооцогдохгүй.
- **Хаана:** `pades/prepare.go` (`encryptKey`), `pades/internal/validate/extract.go` (`encryptRef`), `pades/PRECHECKS.md` #4.
- **Шалгасан:** `TestEncryptDirectDict` (AES-256 шууд толь, RC4 `/Encrypt<<`, лавлагаа, `/EncryptMetadata` → encrypted
  биш) — хуучин regex-ээр AES-256/RC4 тохиолдол унахыг баталсан.
### Tests — PRECHECKS #2b: хууль ёсны ObjStm баримтын хуурамч татгалзлын хамгаалалт

- **Юу:** `pades/testdata/objstm/` (qpdf 12.4.2 `--object-streams=generate`): Chrome 155 «Save as PDF» гаралт,
  linearized + ObjStm, гарын үсэгтэй хоёр (pdfcpu stamp, macOS-ийн eID гарын үсэгтэй баримт; бүтнээр дахин бичсэн тул
  зөвхөн бүтцийн шалгалтад). `TestObjStmLegitAccepted` — эдгээр ба `golden/input/{quartz,desktop}-objstm.pdf`-д
  `CheckStructure` зөвшөөрнө; гарын үсэггүйд `ValidatePDF` → `PDF_NO_SIGNATURE`, `Prepare` амжилттай. Шинэ файлууд
  `FuzzValidatePDF`-ийн seed болно.
- **Яагаад:** #2b-ийн ObjStm мөчлөгийн дүрэм бодит ObjStm-тэй баримтыг татгалзахгүйг батлах.
- **Шалгасан:** 6 файл бүгд ObjStm агуулагчийн шалгалтын замаар явсныг (түр `len(containers) > 0 → ErrStructure`
  болгоход 6 бүгд унасан) баталсан; дүрэм өөрчлөгдөөгүй; fuzz 2.5 мин олдворгүй.
### Security — `pades`: цуцлалтын нотолгооны тохирол/шинэлэг байдал, revoked = хатуу алдаа, гүн давхарласан PDF (v0.7.2)

- **Юу (зан төлөвийн өөрчлөлт — аюулгүй байдлын засвар):**
  - `ValidatePDF` / `Verify` (DSS ба онлайн): OCSP нь ЭНЭ гэрчилгээнийх байх ёстой — CertID = гинжийн олгогчийн
    нэр/түлхүүрийн hash + serial (өмнө нь зөвхөн serial, аль ч eID олгогчийн гарын үсэгтэй хариу тооцогддог байв). CRL нь
    гэрчилгээний олгогчийнх (нэр = олгогчийн subject, AKI = SKI, гарын үсэг) — өмнө нь өөр eID олгогчийн (05) serial-ийг
    агуулаагүй CRL «good» болдог байв. «good» нотолгоо шалгах цагт (цагийн тэмдгийн цаг, эс бөгөөс `Time`/одоо) шинэлэг
    байх ёстой: thisUpdate ≤ одоо+5 мин, nextUpdate ≥ шалгах цаг−5 мин, thisUpdate ≥ шалгах цаг−24 ц эсвэл
    thisUpdate…nextUpdate нь шалгах цагийг хамарна (`validate.FreshAt`, `RevocationMaxAge`, `RevocationClockSkew`) — өмнө
    нь DSS-ийн 400 хоногийн өмнөх OCSP `valid` өгдөг байв. Олгогчийн гарын үсэгтэй «revoked» (OCSP/CRL, онлайн/DSS) нь
    «good»-ийг үргэлж давна (өмнө нь DSS-д good OCSP + revoked CRL → `valid`; онлайн good нь DSS-ийн revoked-ийг дардаг байв).
    **Өмнө `valid` байсан зарим баримт одоо `indeterminate` (`revocation_unavailable`) эсвэл `invalid` (`revoked`).**
  - `Complete`: OCSP «revoked» эсвэл гэрчилгээг агуулсан CRL → тэр дор нь `LTV_UNAVAILABLE` + `errors.Is(err,
    pades.ErrCertificateRevoked)`, дахин оролдохгүй (өмнө нь revoked OCSP-г алгасаад CRL-ээр DSS угсарч амжилттай
    дуусдаг байв). OCSP/CRL-д мөн CertID/олгогч/шинэлэг байдлын дүрэм.
  - `Prepare` / `ValidatePDF` / `Verify` / `Complete`: задлахын өмнө массив/толийн давхарлалт > 256 → `PDF_INVALID`
    (`Complete` — `STATE_INVALID`), `errors.Is(err, pades.ErrPDFStructure)` — өмнө нь ~2 MB `[[[…` баримт digitorus/pdf-ийн
    рекурсээр `fatal error: stack overflow` (recover барихгүй) өгч процессыг унагадаг байв.
- **Шинэ API (нэмэлт):** `pades.ErrCertificateRevoked`, `pades.ErrPDFStructure`.
- **Яагаад:** 10-15 SDK аудитын олдвор 1–5 (fail-open цуцлалт, crash).
- **Хаана:** `pades/internal/validate/revocation.go` (FreshAt, OCSPCertIDMatches, CRLFor), `nesting.go` (CheckStructure),
  `validate.go` (StatusSource-д cert/issuer/цаг), `ltv.go`; `pades/trust.go` (dssStatus), `pades/validatepdf.go`
  (onlineStatus), `pades/ltv.go` (collectLTV), `pades/complete.go`, `pades/prepare.go`, `pades/errors.go`; README §7.2,
  PRECHECKS.md #2a. Golden **v4** (`pades/testdata/validate/`, +13: `dss-ocsp-stale`, `-expired`, `-future`,
  `-other-serial`, `-other-issuer`, `-revoked`, `-revoked-after-signing`, `dss-crl-revoked`, `-wrong-issuer`, `-only`,
  `dss-no-revocation`, `deep-nesting`, `deep-nesting-objstm`; `issuers`-д тестийн `pki/05.pem`); v3 тохиолдлууд байт-ижил.
- **Шалгасан:** `go test -race ./...`, `go vet`, gofmt, `GOOS=linux GOARCH=amd64 go build`, staticcheck (шинэ анхааруулга
  алга), govulncheck (0). Шинэ тестүүдийг v0.7.1-ийн код дээр ажиллуулж унахыг баталсан: golden v4-ийн 8 тохиолдол
  (stale/expired/future/other-issuer/crl-revoked/crl-wrong-issuer → `valid`, deep-nesting* → `PDF_NO_SIGNATURE`),
  `TestValidatePDFOnlineRevocationEvidence` (3 дэд), `TestCompleteRevokedIsHardFailure` (2 дэд — хуучин нь амжилттай);
  3 MB давхарлалт хуучин кодонд `fatal error: stack overflow`.
- **Үлдсэн:** TS/Swift/Kotlin/.NET port-ууд golden v4-ийг давтах; CA-ийн `validate` хуулбарт ижил дүрэм (LTV хамралтын
  CertID/CRL/шинэлэг байдал).
### Security — `pades`: ObjStm мөчлөг ба /Size-аар процесс унах / гацах (fuzz олсон)

- **Юу:** `validate.CheckStructure` (Prepare / ValidatePDF / Verify / Complete-ийн урьдчилсан шалгалт) нь дараахыг
  `PDF_INVALID` (`Complete` — `STATE_INVALID`), `errors.Is(err, pades.ErrPDFStructure)` болгоно:
  - ObjStm доторх объектын агуулагч stream нь өөрөө ObjStm-д (өөрийгөө агуулах эсвэл харилцан мөчлөг);
  - ObjStm-ийн толгойн лавлагаа (`/Length` г.м.) ObjStm доторх объект руу заасан; `/Extends` мөчлөг / > 64 гинж;
  - trailer эсвэл xref stream-ийн `/Size` > 2 097 152.
  Өмнө нь ~8 KB баримт digitorus/pdf-ийн мөчлөгийн рекурсээр `fatal error: stack overflow` (recover барихгүй, процесс
  бүхэлдээ унана), `/Size 10000000000` — хязгааргүй давталт (Linux-д 400 GB хуваарилалт) өгдөг байв.
- **Яагаад:** `FuzzValidatePDF` эхний 4 секундэд олсон; v0.7.2-ийн давхарлалтын засвартай ижил ангиллын DoS.
- **Хаана:** `pades/internal/validate/objstm.go` (`checkObjStmGraph` — digitorus-ийн экспортлоогүй xref талбарыг
  reflect-ээр уншина; бүтэц өөрчлөгдвөл fail-closed), `nesting.go` (`/Size`), `pades/PRECHECKS.md` #2b.
- **Шалгасан:** `TestCheckStructureObjStmGraph` (хууль ёсны ObjStm + /Size = хязгаар задарна; 4 муу тохиолдол) — шалгалтыг
  түр унтраахад self / mutual / /Length тохиолдлууд `fatal error: stack overflow`, /Size 10^10 30 с timeout өгснийг
  баталсан; fuzz crash `pades/testdata/fuzz/FuzzValidatePDF/c8b2f6dc9d5d37bf` regression seed; `TestCheckStructureCorpus`
  (хуурамч татгалзалгүй).
- **Үлдсэн:** TS/Swift/Kotlin/.NET port-ууд PRECHECKS #2b-г давтах (задлагч нь мөчлөгт хамгаалалттай бол код л тааруулна).
### Changed — 10-15 SDK аудитын Low олдворууд: PII-гүй алдаа, https BaseURL, CI-ийн staticcheck/govulncheck/fuzz, devicelink golden drift

- **Юу:**
  - `maskPath` нь `/linked/{documentNumber}`-ийг ч нууна (`/signature/notification/linked/…`) — өмнө нь баримтын
    дугаар `NetworkError.Op` / `ResponseTooLargeError` / алдааны текстэд орж болдог байв.
  - `pades.Complete`-ийн LTV/цуцлалтын алдааны текст иргэний гэрчилгээний CN (овог, нэр)-ийн оронд `serial <hex>`-ээр
    заана (`pades/ltv.go` `certRef`).
  - **Зан төлөвийн өөрчлөлт:** `ResolveBaseURL` / `NewClient` нь `http://`-ийг зөвхөн `localhost` / loopback IP
    (127.0.0.0/8, ::1)-д зөвшөөрнө; бусад `http://` → алдаа (API secret сүлжээгээр нээлттэй явахгүй).
  - CI: `lint` job (`staticcheck@v0.8.2`, `govulncheck@v1.8.0`, Go stable) ба `fuzz` job (`FuzzValidatePDF`, 30 с).
    staticcheck-ийн өмнөх 9 олдвор засагдсан (ашиглагдаагүй талбар, `t.Fatal(fmt.Sprintf)`, deprecated
    `timestamp.CreateResponse` → `CreateResponseWithOpts(…, crypto.SHA256)` (байт-ижил), тестийн U+202E/U+200E →
    escape, `Catalog` алдааны мөрөнд `//lint:ignore ST1005`).
  - `testdata/devicelink_golden.json`-ийн sha256-ийг pin хийсэн (`TestDeviceLinkGoldenPinned`); `EID_CA_REPO` (CA
    репогийн локал clone) өгвөл canonical файлтай байт-ижил эсэхийг мөн шалгана (CA репо private тул CI-д алгасна).
  - `FuzzValidatePDF` (`pades/fuzz_test.go`): ValidatePDF (offline) + Verify; seed = репогийн бүх тестийн PDF + олдсон
    crash (`pades/testdata/fuzz/`). Seed-үүд энгийн `go test`-д ажиллана.
- **Яагаад:** 10-15 SDK аудитын Low олдворууд.
- **Хаана:** `errors.go`, `client.go`, `pades/ltv.go`, `.github/workflows/ci.yml`, `devicelink_test.go`,
  `pades/fuzz_test.go`; тест: `TestMaskPathAllRoutes`, `TestResolveBaseURL`, `TestCompleteRevokedIsHardFailure` /
  `TestCollectLTVRejectsForeignEvidence` (`noSubjectCN`), `TestDeviceLinkGoldenPinned`.
- **Шалгасан:** gofmt, `go vet`, `go test -race ./...`, `GOOS=linux GOARCH=amd64 go build`, staticcheck v0.8.2 (0),
  govulncheck v1.8.0 Go 1.27.2-оор (0 дуудагдах эмзэг байдал), fuzz нийт ~10 мин (засварын дараа олдворгүй).

## v0.7.1 — 2026-10-17

### Fixed — `pades.ValidatePDF`: шифрлэгдсэн PDF → `PDF_ENCRYPTED` (v0.7.1)

- **Юу:** `/Encrypt`-тэй баримт (RC4, AES-128, AES-256; хоосон хэрэглэгчийн нууц үгтэй ч) одоо `PDF_ENCRYPTED`
  («шифрлэгдсэн PDF-ийг шалгах боломжгүй — нууцлалыг арилгаад дахин оролдоно уу») буцаана.
- **Яагаад:** digitorus/pdf хоосон нууц үгээр тайлахдаа RC4-д гарын үсгийн `/Contents`-ийг (спекээр шифрлэгддэггүй)
  эвдэж зөв гарын үсгийг `malformed_signature` (invalid) гэж буруу тайлагнадаг, AES-128-д panic → `PDF_INVALID`,
  AES-256 / нууц үгтэйд `PDF_INVALID` — шалтгааныг хэлдэггүй байв. TS SDK `validatePdf` (0.20.1) ба CA
  (`encrypted` код) ижил зан төлөвтэй болно.
- **Хаана:** `pades/internal/validate/extract.go` (`ErrEncrypted`; trailer `Keys()`-ээр — resolve хийхгүй; reader
  нээгдэхгүй бол `/Encrypt n g R`), `pades/validatepdf.go`, conformance `pades/testdata/validate/` (+4 тохиолдол:
  `encrypted-rc4-128`, `encrypted-aes-128`, `encrypted-aes-256`, `encrypted-user-password`).
- **Шалгасан:** `go test ./...`, `go vet ./...`; өмнөх зан төлөвийг (RC4 → invalid/malformed, AES → PDF_INVALID) ижил
  файлууд дээр v0.7.0-аар давтаж баталсан.

## v0.7.0 — 2026-10-17

### Нэмэгдсэн — `pades.ValidatePDF` (v0.7.0)

- **Юу:** `pades.ValidatePDF(ctx, pdf, ValidateOptions)` — RP өөрийн backend дээр гарын үсэгтэй PDF-ийг CA-ийн нийтийн
  шалгагчийн (`/v3/validate/pdf`) кодоор шалгана, ижил JSON тайлан. Онлайн цуцлалт (AIA OCSP → CDP CRL → DSS fallback,
  `Offline` сонголт), `certificate_level` (eid.CertificateLevelOf), `key_medium` (CA !377; SDK-д гэрчилгээнээс: phone|unknown).
  Шинэ код `PDF_NO_SIGNATURE`; `PDF_TOO_MANY_SIGNATURES` (16-аас их). `Verify` нь `ValidatePDF`+Offline (deprecated, хуучин зан).
- **Засвар:** DSS-ийн OCSP-д олгогч өөрөө зурж өөрийн cert-ээ шигтгэсэн хариуг (RFC 6960 §4.2.2.2) хүлээн авна (v0.6.0
  NewOCSPChecker-тэй ижил).
- **Бусад (CA !377):** `CodeAccountDeletePending` (токен олголтын 409 `ACCOUNT_DELETE_PENDING`); contract тест
  `pdfSigning.registerErrorCodes`-ийг заавал тулгана; `PKICertificate.RevokedAt` SUPERSEDED мөрд ч ирнэ (doc).
- **Яагаад:** хэрэглэгчийн шийдвэр 10-16 — PDF-ийг хөтөч (TS `validatePdf`) ба RP backend (Go) дээр серверт илгээлгүй шалгана.
- **Хаана:** `pades/validatepdf.go`, `pades/verify.go`, `pades/trust.go`, `pades/internal/validate` (CertificateLevel,
  KeyMedium талбар, `CorpusHook` — зөвхөн тест), `pades/testdata/validate/` (conformance багц), `token.go`, `person.go`.
- **Шалгасан:** `go test ./...` (ValidateGolden 25 тохиолдол: зөв B-LT, objstm/linearized, олон revision, харагдах,
  tampered, modified-after-signing, untrusted, QUALIFIED/ADVANCED, онлайн good/revoked/revoked-after/CRL/хариугүй, хуучин
  stamp, гарын үсэггүй, PDF биш); TS SDK 0.20.0 ижил багцыг deep-equal давтана; differential corpus (Go тестийн 121 PDF)
  дээр TS extract 163/163, revisions 161/161, тайлан 121/121 ижил.
- **DN формат бэхэлсэн:** тайлангийн `certificate.subject/issuer` нь Go ≤1.26-ийн `pkix.Name.String()` хэлбэр (CA прод
  golang:1.26.9) — Go 1.27 танихгүй атрибутыг «#hex»-ийн оронд бичвэрээр гаргадаг болсон тул toolchain-аар өөрчлөгдөхгүй
  (`internal/validate/dn.go`; Go 1.25 ба 1.27-д тест ногоон).

## v0.6.0 — 2026-10-16

### ⚠️ BREAKING — аюулгүй анхдагч (SDK Багц 2, TS 0.19.0-тэй 1:1)

- **Гэрчилгээний зориулалт анхдагчаар шалгагдана** (өмнө `CheckKeyUsage: false` анхдагч). Нэвтрэлтийн (PIN1,
  P-CITIZEN-AUTH) түлхүүрийн гарын үсэг `ValidateSign`-д тэнцдэг байсан (AUTH гэрчилгээнд EKU emailProtection бий тул
  `x509.Verify`-аар өнгөрдөг байв) — одоо KU nonRepudiation алга гэж татгалзана. Унтраах: `SkipKeyUsageCheck: true`
  (шинэ, зөвлөхгүй); `CheckKeyUsage` — deprecated, нөлөөгүй (эвдэхгүйн тулд үлдсэн).
- **`AllowedIssuerSKIs` анхдагч `[]string{CitizenIssuingCASKI}`** (TrustAnchorsPEM тохируулсан үед). Ижил root-ийн
  доорх өөр CA (байгууллагын 05 г.м.)-ийн гэрчилгээ иргэнийх гэж тэнцэхгүй. Унтраах: `AllowAnyIssuer: true` (шинэ);
  жагсаалт өгвөл түүгээр шалгана.
- **Түвшин гэрчилгээнээс** (`CertificateLevelOf`, шинэ): SIGN-д qcStatements QcCompliance → QUALIFIED (+ QcSSCD → QSCD),
  qcStatements-гүй → ADVANCED; AUTH-д (CA qcStatements бичдэггүй) KeyUsage keyEncipherment (утасны профайл) →
  QUALIFIED, үгүй (токен) → ADVANCED. Хариуны утга гэрчилгээнийхээс өндөр бол `*ValidationError`, бага бол хариуных.
  `VerifiedIdentity` / `VerifiedSignature` / `Signer`-ийн `CertificateLevel` = энэ утга. Хариунд түвшин алга бол
  гэрчилгээнийх (өмнө татгалздаг байв).
- **`Token.AuthVerify(ctx, ch *TokenAuthChallenge, certDER, signature)`** — эхний аргумент challenge (өмнө
  `challengeID string`). SDK CA-ийн OK-д дангаар итгэхгүй: `ch.RPUUID` = энэ RP, r||s нь
  `TokenAuthDigest(RPUUID, Challenge)` дээр гэрчилгээний түлхүүрээр таарах, гэрчилгээ `Config.Trust`-аар (хугацаа,
  KU/EKU auth, гинж, issuer) хүчинтэйг CA руу илгээхээс өмнө шалгана.
- **`eidlogin`: `start` анхдагч хязгаар** нэг IP-ээс 60 с-д 20 (`DefaultRateLimit()["start"]`; `ClientIP` өгсөн бол).
  Унтраах: `RateLimits: map[string]RateRule{"start": {}}`.

### Засвар / нэмэлт

- `eidlogin` санах ойн хязгаарлагч: 10 000 түлхүүрээс хэтэрвэл map-ийг бүхэлд нь цэвэрлэдэг байсныг (10k өөр түлхүүрээр
  дүүргэж тухайн дугаарын push хязгаарыг тойрох боломжтой байв, `eidlogin.go` windowLimiter) — цонх нь өнгөрсөнийг
  цэвэрлээд, дүүрэн хэвээр бол шинэ түлхүүрийг татгалзана.
- `eidlogin.NewMemoryStore()` ≤ `MemoryStoreMax` (10 000): дүүрвэл `ErrStoreFull`, start 503 `{"error":"busy"}`;
  эхэлсэн нэвтрэлтийг устгахгүй.
- `CitizenIntermediatesPEM` (02 → 03 → 04, `pades/internal/eidcrypto/chain`-тэй байт-ижил — тестээр тулгана);
  `IntermediatesPEM` nil бол анхдагч — README-ийн `TrustConfig{TrustAnchorsPEM: []string{NationalRootCAPEM}}` жишээ шууд
  ажиллана (өмнө `intermediates` хувьсагч тодорхойгүй, өгөхгүй бол гинж тасарна).
- **`pades.Complete`: LTV retry** (TS 0.18.3-тай ижил) — OCSP/CRL цуглуулалт унавал ижил state, гарын үсэг, TSA
  timestamp-аар өөрөө дахин оролдоно: `CompleteOptions.LTVRetries` (`*int`; nil = `DefaultLTVRetries` 2, нийт 3, хүлээлт
  ~1 с, ~3 с + 0–25% jitter; 0 — унтраах; 0–10-аас гадуур → `REQUEST_INVALID`); бүгд унавал `LTV_UNAVAILABLE`; ctx
  цуцлалт хүлээлтийг тасална. PIN дахин асуухгүй. Портал (eidmongolia) өөрийн retry-г (!161) устгахаар төлөвлөж байна.
- **`NewOCSPChecker`: олгогч өөрөө зурж, хариундаа ӨӨРИЙН гэрчилгээг шигтгэсэн OCSP хариу** (RFC 6960 §4.2.2.2-оор
  хүчинтэй) `x/crypto/ocsp`-д «bad OCSP signature» гэж татгалзагддаг байв (шигтгэсэн cert-ийг issuer-ээр зурагдсан байхыг
  шаарддаг). Шигтгэсэн cert нь issuer мөн (байт-ижил эсвэл subject+SPKI — дахин олгосон хуулбар) бол хариуг issuer-ийн
  түлхүүрээр шалгана; delegated responder (EKU OCSPSigning) зам хэвээр, өөр түлхүүрээр зурсан бол signature алдаа.
  Хаана: `ocsp.go`; тест `TestOCSPIssuerSignedEmbeddedIssuer` (засваргүйгээр унадгийг шалгасан). Портал түр
  `ocsp_issuer_signed.go` transport-оор тойрч байгаа — **v0.6.0-аас тойрох шаардлагагүй**.
- Contract тест: discovery-ийн `pdfSigning.registerErrorCodes` == `PDFRegisterErrorCodes` (олонлогоор); CA-д талбар
  гарахаас өмнө skip + WARN.
- `PDF.RegisterSignature`-ийн 80 с (`DefaultPDFTimeout`) хэвээр; TS 0.19.0 ижил болсон (өмнө TS 15 с).

Шилжих: `AuthVerify(ctx, ch.ChallengeID, …)` → `AuthVerify(ctx, ch, …)`; `CheckKeyUsage: true`-г устгаж болно (нөлөөгүй);
тест/dev-ийн өөр CA-тай орчин → `AllowAnyIssuer: true`.

Хаана: `validator.go`, `certchoice.go`, `roots.go`, `token.go`, `client.go`, `eidlogin/eidlogin.go`, `pades/complete.go`,
`contract_test.go`, README, `doc.go`.
Шалгасан: `go vet ./...`, `go test ./...`, `go test -tags contract -run Contract .` (4 pass, 1 skip),
`GOOS=linux GOARCH=amd64 go build ./...`. Шинэ тест: PIN1 гарын үсэг ValidateSign-д унах, анхдагч issuer,
`TestCertificateLevelFromCertificate`, `TestCitizenIntermediatesPEM`, token auth-ийн локал шалгалт (CA руу явахгүй),
`TestDefaultStartLimit`, `TestWindowLimiterFullFailsClosed`, `TestMemoryStoreCap`, `TestCompleteLTVRetry` (2 унаад 3 дахь
нь golden-той байт-ижил; 3 унавал LTV_UNAVAILABLE; 0; -1/11; ctx cancel).
Прод DB (read-only, 2026-10-16): идэвхтэй утасны SIGN 66/66 QcCompliance-тэй, AUTH 67/67 KU DS|KE, токен AUTH 3 KU DS,
токен SIGN 3 qc-гүй — бүгд «eID Mongolia Issuing CA»-аас; анхдагч солигдсоноор одоогийн иргэд унахгүй.

## v0.5.2 — 2026-10-16

### Нэмэгдсэн

- **`POST /pdf/signatures`-ийн `Code*` тогтмолууд ба `PDFRegisterErrorCodes`** — CA main `pades_register.go`,
  `handlers_pdf.go` (2026-10-16)-ийн бүх код: `CodeRequestTooLarge`, `CodeCMSInvalid`, `CodeSignatureInvalid`,
  `CodeTimestampInvalid`, `CodeSignerMismatch`, `CodeSignerCertInvalid`, `CodeTokenCertInvalid`, `CodeTokenOrgMismatch`,
  `CodeSessionMismatch`, `CodeSessionNotComplete`, `CodeSessionFailed`, `CodeClaimedRoleMismatch`, `CodeDocIDConflict`,
  `CodeRegistryConflict`, `CodeDocNotFound`, `CodePriorMismatch` (+ одоо байгаа `CodeRequestInvalid`,
  `CodeRepresentationRevoked`, `CodeRateLimited`, `CodeStateUnavailable`). Яагаад: TS SDK 0.18.3-ийн
  `PDF_REGISTER_ERROR_CODES`-тэй нийцүүлэх (contract журам). Хаана: `pdfregister.go`.

Шалгасан: `go vet ./...`, `go test ./...` (шинэ `TestPDFRegisterErrorCodes`), `GOOS=linux GOARCH=amd64 go build ./...`.

- **`NewOCSPChecker` (портал өөрийн ocsp.go-г үүгээр солиход):**
  - `OCSPOptions.Observe func(OCSPObservation)` — шалгалт бүрд (кэшээс ч) `Status`, `Responder` URL, `Duration`, `Cached`,
    `Err`; serial/нэр орохгүй.
  - Хариугүй үед `RevocationUnknown` + `*OCSPError` (`Kind`: no_responder / no_issuer / timeout / network / http_status
    (+`HTTPStatus`) / responder_status / parse / signature / invalid; `errors.Is(err, ErrOCSPNoAnswer)`). Өмнө нь
    `RevocationUnknown, nil` — шалтгаангүй. `Validator.CheckRevocationWith` үүнийг unknown-оор горимоор шийднэ (soft →
    `unchecked`, nil; hard → `*ValidationError{Cause}`; `ValidationError.Unwrap` нэмэгдсэн) — `eidlogin`-ий зан хэвээр.
    **Анхаар:** checker-ийг шууд дууддаг код одоо `err != nil` авна (status нь `RevocationUnknown` хэвээр).
  - Кэш = min(`CacheTTL` (анхдагч 5 мин; сөрөг = кэшгүй), хариуны `NextUpdate` − одоо).
  - Delegated responder (RFC 6960 §4.2.2.2): ocsp.eidmongolia.mn-ийн бодит хариу (санамсаргүй serial, status unknown,
    «eID OCSP Responder» шигтгэсэн, EKU OCSPSigning) `testdata/ocsp-eid-delegated.der`-ээр тест — x/crypto
    `ParseResponseForCert` болон SDK-ийн шалгалт аль хэдийн зөвшөөрдөг байсныг баталгаажуулав (татгалзалт
    давтагдаагүй); өөр олгогчоор → `signature`.
  Шалгасан: `go test ./...`, `go test -race -run 'OCSP|Revocation'` (шинэ: TestOCSPErrorKinds, TestOCSPObserveAndNextUpdateCache,
  TestOCSPRealDelegatedResponder; TestOCSPChecker typed алдаагаар шинэчлэгдсэн), eidlogin тестүүд ногоон.
### README: share «туг унтраалттай» тэмдэглэл хасав

- **Юу/яагаад:** CA (ca-eidmongolia-mn !374) `rp./share`-ийн туг хасагдаж үргэлж асаалттай; README-ийн callout ба 503
  мөрийг шинэчлэв. Код өөрчлөгдөөгүй — `SHARE_DISABLED` код хуучин CA-д нийцүүлж хэвээр.
- **Шалгасан:** зөвхөн README; `grep -n "унтраалттай" README.md` — 0.

## v0.5.1 — 2026-10-16

### Нэмэгдсэн — токены сунгалтын scope түгжээ: TOKEN_SCOPE_CHANGE (CA !373)

- **Юу:** `CodeTokenScopeChange` (`TOKEN_SCOPE_CHANGE`), `CodeTokenInUse` (`TOKEN_IN_USE`) тогтмол;
  `c.Token.CertificateInfo(ctx)` → discovery-ийн `tokenCertificate` блок (`TokenCertInfo`, `ScopeLockedOnRenewal`);
  `IssueCertificate` / `CertificateResult`-ийн doc, `TokenCertSessionBlock.ErrorCode`-ийн жагсаалт, README §3.7-д дүрэм.
- **Яагаад:** CA main 0d1f3f63 (!373): ижил `tokenSerial` дээр ACTIVE бүртгэлтэй үед сунгалт scope-ийг (хувийн ↔
  байгууллага, өөр `onBehalfOf`) солих гэвэл `POST /token/certificate`, `GET /token/certificate/{id}` 409
  `TOKEN_SCOPE_CHANGE`, session-ий `tokenCertificate.errorCode` мөн; override үгүй — иргэн eID апп-аас токеноо
  цуцлаад шинээр олгуулна. Discovery: `tokenCertificate.scopeLockedOnRenewal: true`.
- **Хаана:** `token.go`, `types.go`, `README.md`, `portal_gaps_test.go`, `contract_test.go`.
- **Шалгасан:** `gofmt`, `go vet`, `go test -race ./...`, `GOOS=linux GOARCH=amd64 go build ./...`,
  `go test -tags contract -run Contract` (live discovery-д `scopeLockedOnRenewal: true`).

## v0.5.0 — 2026-10-16

- **Нэмэгдсэн — `Client.Share`: гарын үсэгтэй файлыг имэйлээр (CA `POST /share`).**
  - Юу: `Share(ctx, ShareRequest{File, Filename, To, Subject, Message, Lang}) (*ShareResult, error)` — multipart
    (`ShareResult{Sent, SHA256, Signatures, DocID, Raw}`); `ShareInfo(ctx)` — discovery-ийн `share` блок (`Enabled`,
    формат, хязгаар, `Quota`). Алдаа `*ShareError` (`APIError` embed + `Unwrap`; `Reason` (422), `Sent`/`Failed`/
    `Recipients` (502 MAIL_FAILED)); кодууд `CodeFileEmpty` … `CodeValidatorBusy`, `ShareErrorCodes`,
    `ShareReason*`, `ShareRecipient*`, `DefaultShareTimeout` (150 с).
  - Нэмэгдсэн: `PersonCertificate.IssuedAt`, `RevokedAt`, `RevocationReason` (RFC 5280 нэр).
  - Яагаад: CA main 0329ef95 (!371) — `rp./share` (туг `EID_SHARE_ENABLED`, одоогоор унтраалттай) ба `/certificates`-ийн
    шинэ талбарууд; портал Go SDK-аар дуудна. TS SDK 0.18.0-тэй ижил.
  - Хаана: `share.go`, `routes.go` (`routeShare`), `client.go`, `person.go`, `share_test.go`, `contract_test.go`
    (`TestContractShare`), README §3.6/§3.8/§5.
  - Шалгасан: `gofmt`, `go vet`, `go test -race ./...`, `GOOS=linux go build`, `go test -tags contract -run Contract`
    live discovery-тэй (share зам, multipart талбар, `share` блок).

## v0.4.0 (BREAKING) — 2026-10-15

- **v0.4.0 (BREAKING): PDF upload клиент устсан.** CA upload-д суурилсан PDF endpoint-уудыг устгасан (`POST
  /pdf/sign/prepare`, `GET /pdf/sign/{id}/document`, `/pdf/token/prepare|{id}/finalize|{id}/document` → 404;
  discovery `endpoints.pdf`-д зөвхөн `signatures`), session-ий `pdf` блок, `PDF_PREPARE_BUSY` / `DOCUMENT_PENDING`
  кодууд ч CA-д алга. SDK тэдгээрийг дуудсаар байсан тул `contract` CI улаан байв. TS SDK 0.15.0-тэй нийцүүлэв.
  Tag энэ PR-д үгүй — PR #18 (visible signature)-тэй хамт v0.4.0.
  - Устсан exported: `PDFService.Prepare`, `.Document`, `.TokenPrepare`, `.TokenFinalize`, `.TokenDocument`;
    `DocumentVerified`; `PDFPrepareInput`, `PDFPrepareSession`, `PDFDeviceLink`, `PDFSignerRef`, `PDFFlowNotification`,
    `PDFFlowDeviceLink`, `PDFTokenPrepareInput`, `PDFTokenPrepareSession`; `SessionResult.PDF`, `PDFSessionBlock`,
    `PDFSigner`, `PDFValidation`, `PDFPending` / `PDFReady` / `PDFFailed` / `PDFExpired`; `Config.PDFMaxBytes`,
    `DefaultPDFMaxBytes`; `CodePDFPrepareBusy`, `CodeDocumentPending` (`RetryableCodes`-оос ч).
  - Үлдсэн (клиент талын PAdES): `pades/`, `PDFService.RegisterSignature` (`POST /pdf/signatures`),
    `PDFSignatureRegistration`, `PDFMedium*`, `Sign.DigestForSigner` / `DeviceLinkForSigner`, certificate-choice.
    `Config.PDFTimeout` / `DefaultPDFTimeout` одоо зөвхөн `RegisterSignature`-д.
  - Шилжилт: `PDF.Prepare` → `Document` → `DocumentVerified`-ийн оронд `pades.Prepare` → `Sign.DigestForSigner` →
    `pades.Complete` → `PDF.RegisterSignature` (README §7). Токен: токен DTBS-ийг зурж `Medium: PDFMediumToken`.
  - Хаана: `pdf.go`, `pdftoken.go` (устсан), `routes.go`, `client.go`, `types.go`, `session.go`, `errors.go`,
    тестүүд (`client_test.go`, `portal_gaps_test.go` — түр алдааны тест `RegisterSignature` руу шилжсэн,
    `x509_gaps_test.go`, `routes_test.go`), README §3.4/§3.7/§5/English.
  - Шалгасан: `gofmt`, `go vet`, `go test -race ./...`, `GOOS=linux GOARCH=amd64 go build ./...`,
    `go test -tags contract -run Contract` live discovery-тэй PASS (21 зам; `/token/auth/*` discovery-д орсон WARN —
    тусдаа).
- **PAdES: харагдах гарын үсэг (сонголттой) + golden v3 + гадны шалгалт (qpdf, pyHanko).**
  - Юу: `PrepareOptions.Appearance` (`page`, `x`, `y`, `width`, `height`, `lang`) — nil бол үл харагдах, v2 golden байт-ижил.
    Харагдах widget `/Rect` (CropBox-ийн харагдах эх, `/Rotate` 0/90/180/270), `/F 4`, `/P`, хуудасны `/Annots`-д
    (incremental), `/AP /N` form XObject (шахалтгүй, verify хуудасны фонт, өөрийн QR): нэр, үүрэг, «eID Mongolia-аар
    зурсан» / «Signed with eID Mongolia», огноо (+08), QR `https://ca.eidmongolia.mn/verify/<docID>/<revIndex>`.
    Дүрэм: `pades/APPEARANCE_SPEC.md` (хэмжээ/тойруулга/wrap/жижгэрэх, багтахгүй → `REQUEST_INVALID`, §5 validator).
  - Validator (own-signer): зөвхөн яг энэ widget + 11 /AP объектыг дахин үүсгэж байт-түвшинд тулгаж хүлээн авна; ObjStm
    доторх хуудсыг шууд объектоор дахин бичихийг (own, page/annots) зөвшөөрнө. Тайланд `visible` талбар.
  - DSS: давхардалгүй байдлыг (ижил DER → нэг stream, массивт нэг удаа; өмнөх DSS-ийн объектыг дахин ашиглах) PROFILE.md §7-д
    тодорхой бичиж, golden бүрд тест (`dssUnique`) — бичигч аль хэдийн ингэж ажилладаг тул гаралт өөрчлөгдөөгүй.
  - CI: `golden-external` job — golden гаралт бүрд `qpdf --check` ба pyHanko (INTACT/VALID/TRUSTED, DSS-ээс LT, timestamp,
    өөрчлөлтийн түвшин, харагдах).
- Хаана: `pades/prepare.go`, `pades/internal/core/{appearance,signature,vpage}.go`, `pades/internal/validate/{appearance,
  revisions,extract,validate}.go`, `pades/internal/padestest`, `pades/{APPEARANCE_SPEC,PROFILE}.md`, `pades/testdata/golden`
  (manifest + 5 тохиолдол, `input/quartz-rotated90.pdf`, `ci/pyhanko_check.py`), `.github/workflows/ci.yml`, README.
- Шалгасан: `TestGolden` (v2 тохиолдлын гаралт өөрчлөгдөөгүй — git diff), `TestOwnVisibleSignature` (хүлээн авах + 17
  халдлага), `TestAppearanceRejects`, `TestVisibleRect`, `TestNum100`; pdfsig (Signature is Valid), qpdf --check,
  pyHanko 0.37 (19 гарын үсэг OK), pdftoppm/PDFKit render, QR-ийг CIDetector-оор уншсан; gofmt, vet, `go test -race ./...`,
  linux build.
- Үлдсэн: CA `server/internal/validate`-д §5-ийг порт (тусдаа агент); native SDK-ууд (TS/Swift/Kotlin/.NET) v3 golden;
  PDFKit (macOS) `/Rotate`-тэй хуудсан дээрх widget-ийг зурдаггүй (poppler зурна) — шалгах.
- **Баримт/тайлбарын зөрүү (аудит 2026-10-15) + CHANGELOG нэгтгэл, guard.**
  - README: install `@v0.4.0`; хамаарал — `eid`/`eidlogin` стандарт сан + `golang.org/x/crypto/ocsp`, `pades` мөн
    `golang.org/x/text`; багцын зам `…/eid-mongolia-sdk-go/eidlogin`; RP бүртгэл — өргөдлийн API
    (`POST /v3/rp-applications`) засвартай (503 `rp_applications_maintenance`), имэйлээр; товчны CDN `@0.15.4`;
    `/token/auth/*` live discovery-д (`endpoints.token.auth_challenge` / `auth_verify`); `REPRESENTATION_REVOKED` =
    `RegisterSignature` ба токены гэрчилгээ олголт. `routeTokenAuth*` → `rpRoutes` (гэрээний тест fail-аар шалгана).
  - **BREAKING (v0.4.0-д):** `eid.CodeTSAUnavailable`, `eid.CodeLTVUnavailable` хасагдсан, `RetryableCodes`-оос ч — CA
    тэдгээрийг буцаадаггүй (CA main `af939ab0`-д шалгасан); клиент талын `pades.CodeTSAUnavailable` /
    `pades.CodeLTVUnavailable` хэвээр. Кодгүй 429/503 + `Retry-After` `Retryable()` хэвээр.
  - Тайлбар: `errors.go` (устсан `PDF_PREPARE_BUSY` / `DOCUMENT_PENDING` / document route-ийн дурдлага), `doc.go` /
    `client.go` (`eid` PDF угсрахгүй — зөвхөн `RegisterSignature`; угсралт = `pades`), `eidlogin.Identity.DocumentNumber`
    = төхөөрөмжийн UUID, `pades/doc.go` (байхгүй mobile/capi/wasm binding), `pades/WIRE.md` (golden nonce = §4).
  - `CHANGELOG.md`: v0.1.6 … v0.3.2 фрагментуудыг tag-аар тулгаж нэгтгэв (sign-session-gaps → v0.2.1; «CA хугацаа
    буцаадаггүй» нь v0.2.2-оос хуучирсныг тэмдэглэв); v0.4.0 (BREAKING) — Unreleased.
  - Guard: `scripts/changelog.sh` (`assemble` / `check-release` / `check-pr`); CI `changelog` job PR-д фрагмент шаардана;
    `.github/workflows/release.yml` — `v*` tag-д фрагмент үлдсэн, гарчиг алга эсвэл «Unreleased» бол улаан.
  - Шалгасан: live `/.well-known/eid`, `/mobile/app-config`, `/v3/rp-applications` (2026-10-15); `gofmt`, `go vet`,
    `go test ./...`, `GOOS=linux GOARCH=amd64 go build ./...`.

## 0.3.2 — 2026-10-14

- **v0.3.2 — `eidlogin`: регистрийн oracle хаалт (decoy + PushFloor), OCSP цуцлалт, аудитын hook (TS 0.15.2-тэй ижил).**
  - **G1 (Critical) — бүртгэлийн oracle.** Push start eID-ийн татгалзалд (танихгүй дугаар) 502, бүртгэлтэйд 200 өгдөг,
    хугацааны доод хязгааргүй байсан — нэвтрээгүй хэн ч регистр eID-д бүртгэлтэй эсэхийг шалгаж болох байв. Одоо eID-ийн
    өөрийн JSON 4xx (401/403/429-ээс бусад) → decoy session: бодит хариутай ижил `{mode, vc (5 оронтой), expiresIn}`,
    ижил cookie, `status` нь eID-ээс асуулгүй `Poll`-ын хугацаанд барьж PENDING → TTL-ийн дараа EXPIRED. Push start-ийн
    хариу бүр (бодит, decoy, 502) ≥ `PushFloor` (анхдагч 1 с, ctx тасарвал зогсоно). 5xx / холболт / JSON бус 4xx (proxy)
    / 401 / 403 → 502, 429 → 429 (eID порталын `HandleEIDStartByNationalID`-тэй ижил: тасалдлыг нуухгүй, дугаараас
    хамааралгүй). Хязгаар decoy-д ч үйлчилнэ. Push-ийн CA `TIMEOUT` → `EXPIRED` (decoy-той ижил төгсгөл). Унтраах: `DisableDecoy`, `DisablePushFloor` (анхааруулгатай).
  - **G2 (High) — цуцлалт.** `finish` нь `ValidateAuth`-ийн дараа гэрчилгээг AIA OCSP-оор шалгана (`Config.Revocation`,
    nil = шинэ `eid.NewOCSPChecker`). revoked / unknown → FAILED `VALIDATION` (500 биш); хариугүй → soft-fail
    (порталын `EID_OCSP=soft`: зөвшөөрч Warn, `Identity.Revocation = unchecked`), `RevocationMode: eid.RevocationHardFail`
    → FAILED. `DisableRevocation` — унтраана. Шинэ: `eid.NewOCSPChecker` (олгогч/OCSPSigning responder-ийн гарын үсэг,
    serial, thisUpdate [−48ц, +5мин], nextUpdate, 2 с timeout, redirect-гүй, 16 KiB, good-ийг 5 мин кэш),
    `Validator.CheckRevocationWith`, `Identity.Revocation`.
  - **G3 (Medium) — аудит.** `Config.OnEvent(ctx, kind, sessionID, meta)`: `push_sent` (meta `decoy`), `push_limited`,
    `refused`, `expired`, `unverified` (`reason`), `flow_refused`, `success` (`flow`, `revocation`), `failed`
    (`endResult`). Регистрийн дугаар биш `pushKey` = HMAC-SHA256(`AuditKey`, дугаар); токен/нууц орохгүй.
- Хаана: `ocsp.go`, `validator.go`, `eidlogin/eidlogin.go`, `eidlogin/security_test.go`, `ocsp_test.go`,
  `eidlogin/eidlogin_test.go` (хуурмаг цаг, event бүртгэл), `README.md` §2, §4.
- Шалгасан: `TestPushDecoyIndistinguishable` (талбар, vc хэлбэр, floor 1 с хуурмаг цагаар, decoy poll eID-ээс асуухгүй,
  EXPIRED, event-д decoy, meta-д регистр алга), `TestPushOutageNotDecoy` (500/proxy400/401 → 502), `TestDecoyAndFloorOptOut`,
  `TestDecoyRateLimited`, `TestRevocation` (revoked/checker алдаа/hard-fail → FAILED VALIDATION; анхдагч soft → unchecked;
  good; disabled), `TestEvents`, `TestOCSPChecker` (good/revoked/unknown, delegated responder, хуучин thisUpdate, 5xx,
  буруу issuer, кэш); `gofmt`, `go vet`, `go test -race ./...`, `GOOS=linux GOARCH=amd64 go build ./...`.
- **PAdES бүртгэл: горим A-ийн өмнөх гарын үсэгтэй баримт + `Created`.**
  - Юу: горим A-аар (CA угсарсан) эхэлж зурагдсан баримтад нэмж зурахад `RegisterSignature` 409 `PRIOR_MISMATCH` авдаг
    байв — `pades.Registration` бүх өмнөх мөрийг CMS-ээр илгээж, `PriorRevisionSHA256`-г дуудагчид гараар ангилуулдаг. CA
    өмнөх мөр бүрийг өөрийнх нь түлхүүрээр таньдаг (клиент — `cms_sha256`, горим A — `sig_rev_sha256` = `sha256(doc[0 :
    ByteRange[2]+ByteRange[3]])`; CA `persistence/models.go` `PDFPrior.Covers`, `pades_finalize.go` `sha256(signed)`), файлаас
    ялгах боломжгүй (профайл 1:1).
  - Засвар: `pades.Registration` → `PriorSignatures []eid.PDFPriorSignature` (`json:"-"`, CA руу илгээхгүй);
    `RegisterSignature` эхлээд CMS-ээр, `PRIOR_MISMATCH` бол эхний k-г revision-оор (k = 1…n), n ≤ 4 бол бүх хослол
    (`priorSplits`, TS-тэй ижил дараалал). `PriorRevisionSHA256` гараар өгвөл хуучин зан.
  - `PDFSignatureRegistered.Created` — 201 → true, 200 (давталт) → false (`httpDoer.postJSONStatus`).
- Хаана: `pdfregister.go`, `client.go`, `pades/register.go`, README.
- Шалгасан: `TestRegisterSignatureReplayAndPriorMismatch`, `TestPriorSplits`, `TestRegisterSignature` (Created),
  `pades` 2 дахь гарын үсэг: `PriorRevisionSHA256[0] == эхнийх SigRevSHA256`, `PriorSignatures`; gofmt, vet,
  `go test -race ./...`, `GOOS=linux GOARCH=amd64 go build ./...`.
- Үлдсэн: native SDK (Swift/Kotlin/.NET)-д ижил засвар тусдаа.

## 0.3.1 — 2026-10-14

- **v0.3.1 — `eidlogin`: өөрийн хязгаар өгөхөд анхдагч push хязгаар алдагддаг байсан (TS 0.15.1-тэй зэрэгцүүлсэн).**
  - `Config.RateLimit` өгөхөд анхдагч (push — нэг дугаарт 3/мин, MFA fatigue) чимээгүй унтардаг байв. Одоо
    `Config.RateLimits map[string]RateRule` (`"start"` | `"push"`) `DefaultRateLimit()`-тэй төрөл тус бүрээр нэгтгэгдэнэ
    (`RateRule{Max, Window}` санах ойн цонх | `{Func}` | `{}` хязгааргүй); `Config.RateLimit` функц анхдагч ДЭЭР
    нэмэгдэнэ. `DefaultRateLimit()` export (шинэ map). Буруу түлхүүр / Window ≤ 0 → `New` алдаа.
  - README: хязгаарлалтын хэсэг, товчны CDN 0.15.1, dark токен (`--eid-<нэр>-dark`) заалт, install v0.3.1.
- Хаана: `eidlogin/eidlogin.go`, `eidlogin/eidlogin_test.go`, `README.md` §2.
- Шалгасан: `TestRateLimitsMergeKeepsDefaultPush` (зөвхөн start өгөхөд push 3/мин идэвхтэй), `TestRateLimitFuncAddsToDefault`,
  `TestRateLimitsOverridePush` (window/off/func, start window), `TestDefaultRateLimitAndValidation`; `gofmt`, `go vet`,
  `go test ./...` (+ `-race` eidlogin), `GOOS=linux GOARCH=amd64 go build`.

## 0.3.0 — 2026-10-14

### Клиент талын PAdES — Go reference (`pades`)

- **Юу:** CA-ийн PAdES бичигч (`server/internal/pdfsign/pades/*`) ба нийтийн шалгагч (`validate/*`)-ийг extract хийв:
  `pades.Prepare` (хөнгөн precheck → verify хуудас → R_sig → DTBS), `pades.Complete` (гарын үсэг шалгах → RFC 3161 →
  CMS → OCSP/CRL (AIA/CDP, genTime-ийн дараа) → DSS → self-validation) → `*Completed` (CA-ийн бүртгэлийн талбаруудтай),
  `pades.Verify` (CA-ийн /v3/validate/pdf-тэй ижил тайлан). Verify хуудас — хоёр хэлтэй (mn анхдагч, en), минимал детерминист writer + өөрийн QR
  (pdfcpu/fpdf/go-qrcode-гүй). Профайлын баримт: `pades/{PROFILE,PAGE_SPEC,PRECHECKS,WIRE}.md`.
- **Яагаад:** PDF eID-ийн серверт очихгүй (CA docs/PADES_CLIENT_SIDE.md); Go нь TS/Swift/Kotlin/C# native SDK-уудын
  reference, golden vector-оор байт-ижил байдлыг баталгаажуулна.
- **Хаана:** `pades/`, `pades/assets` (Noto Sans OFL, zlib тогтмол asset + metrics.json), `pades/internal/{core,qr,
  validate,eidcrypto,padestest}`, golden `pades/testdata/golden/`. `go.mod`: go 1.22 → 1.25 (тестийн хамаарал pdfcpu
  v0.12.0), CI matrix 1.25/stable.
- **CA-аас зөрөх:** xref stream шахалтгүй; шууд `/Info` trailer-т хуулна; `/M` үргэлж +08:00; verify хуудас шинэ writer;
  үндэсний CRL-ийг `https://crl.eidmongolia.mn/` толиноос татна;
  prepare-д validator биш хөнгөн precheck (бүртгэлийн оронд eID олгогч + SubFilter-ээр «гадны» гарын үсэг); цуцлалтын
  төлөв DSS-ийн OCSP/CRL-ээс; задлагч процесс дотор.
- **Шалгасан:** `go test -race ./...` (Go 1.25, 1.27), golden (prepare+complete байт-ижил), desktop Swift golden,
  e2e (RSA/ECDSA r‖s, DER), QR-ийг CoreImage-ээр, хуудсыг PDFKit-ээр уншиж (текст ToUnicode, QR decode) шалгав,
  `GOOS=linux GOARCH=amd64 go build ./...`.
- **Бүртгэл (CA §4.3/§4.3.1):** `eid.PDFSignatureRegistration` + `PDFService.RegisterSignature` (`POST /pdf/signatures`,
  CA dto-тэй ижил бие, `signerEtsi`), `pades.Registration(completed, opts)`; `Representation.ClaimedRole` (CA !352).
  RSASSA-PSS гарын үсгийг `Complete` `REQUEST_INVALID`-аар татгалзана (DigestForSigner/DeviceLinkForSigner-ийн анхдагч
  sha256WithRSAEncryption). README-ийн жишээ `pades/example_test.go`-оор compile хийгдэнэ; contract тест
  `TestContractPDFSignaturesBody` (discovery-ийн биеийн талбар = SDK-ийн JSON түлхүүр).

## 0.2.2 — 2026-10-14

- **v0.2.2 — CA !357 (fd3acf14, прод 2026-10-14)-тэй нийцүүлэв.**
  - `ExpiresAt`: session start хариуны CA-ийн `expiresAt` (RFC 3339) — sign / certificate-choice (push, device-link,
    linked) ба auth (push, device-link). Талбаргүй / задрахгүй (хуучин CA) үед sign/cert-choice-д `SessionExpiry`
    тооцоолол, auth-д тэг.
  - `errors.Is` sentinel: `ErrNoSigningCertificate` (409 `NO_SIGNING_CERTIFICATE`), `ErrCertChoiceInvalid` (409
    `CERT_CHOICE_INVALID`), `ErrRequestInvalid` (400 `REQUEST_INVALID`) — `*APIError.Is` нь `Code`-оор тулгана;
    `Code*` тогтмолууд. `errors.As(&*APIError)` хэвээр.
- Хаана: `auth.go`, `sign.go`, `certchoice.go`, `errors.go`, `types.go`, `README.md`.
- Шалгасан: `session_start_test.go` (CA expiresAt / fallback / typed алдаа); `gofmt`, `go vet`, `go test ./...`,
  `GOOS=linux go build`.

## 0.2.1 — 2026-10-14

- **v0.2.1 — `eidlogin` засвар (TS 0.14.1-тэй зэрэгцүүлсэн; demo интеграцаас ирсэн асуудлууд).**
  - `Identity.SessionID` нэмэв (DocumentNumber, Certificate байсан) — RP дараагийн алхамд (гарын үсэг, гэрчилгээ холбох).
    Tx нь OnSuccess-оос өмнө атомар устгагдах (нэг удаа) хэвээр — баримтжуулав.
  - `ForwardedClientIP(hops)` (XFF баруунаас n, эсвэл X-Real-IP; hop дутвал "") ба `RemoteAddrIP` — `Config.ClientIP`-д
    бэлэн; TS-ийн `trustProxy`/`getClientIp`-тэй ижил дүрэм. `ClientIP` nil бол `New` нэг удаа Warn.
  - README: клиент IP, Redis store жишээ (go-redis, SDK хамааралгүй), eID аппын доод хувилбар (iOS 2.2.3 (59),
    Android 2.2.3 (60); app-config min iOS 2.2.7 / Android 83 — 10-14 шалгасан), товчны CDN 0.14.1.
- Хаана: `eidlogin/eidlogin.go`, `eidlogin/eidlogin_test.go`, `README.md` §2.
- Шалгасан: `TestQRFlow` (SessionID/DocumentNumber/Certificate), `TestForwardedClientIP`, `TestForwardedClientIPRateLimit`;
  `gofmt`, `go vet`, `go test ./...`, `GOOS=linux go build`.
- **Sign session-ий дутуу хэсгүүд (client-side PAdES)** — v0.2.1-д гарсан (PR #11 tag-гүй; v0.2.1 release-д
  орсон). Портал HASH sign (RAW_DIGEST_SIGNATURE, digest = 32 байт DTBS)-д олсон дутуу:
  - **Device-link sign:** `Sign.DeviceLinkByEtsi` / `DeviceLinkByDocument` (`POST /signature/device-link/{etsi|document}/…`)
    — `initialCallbackUrl`, `interactions`, `fileName`, `onBehalfOf`, RAW_DIGEST параметрүүд. `DeviceLinkSession.LinkInput`
    — auth/sign/cert холбоосын `BuildDeviceLink` оролтыг session-оос угсарна. `SignContext` (`NotificationSession.Sign`,
    `DeviceLinkSession.Sign`) — илгээсэн digest/hash/алгоритм/interactions/callback.
  - **Certificate-choice:** `Sign.CertificateChoiceByEtsi`, `Sign.CertificateChoiceDeviceLink` (зөвхөн QR — CA-ийн хүсэлт
    callback авдаггүй), `Validator.ValidateCertificateChoice` → `Signer{Certificate, DocumentNumber, CertChoiceSessionID}`.
  - **Signer-ээр зурах:** `Sign.DigestForSigner` (`/signature/notification/linked/{documentNumber}` +
    `linkedSessionID`, cert choice-гүй бол `/notification/document/…`), `Sign.DeviceLinkForSigner`
    (`/signature/device-link/document/…`). Олон утастай иргэнд etsi-ээр эхлүүлбэл өөр утас зурж CMS эвдэрдэг тул
    documentNumber-аар л. Анхдагч `sha256WithRSAEncryption` + SHA-256; digest-ийн уртыг хүсэлтээс өмнө шалгана.
  - **`ValidateSignOptions.ExpectedAlgorithm`** — хүссэн RSA алгоритмаас өөр хариу (ж: PKCS#1 хүссэнд rsassa-pss) →
    `*ValidationError`; CA-ийн хуучин threshold-ECDSA credential-ийн `ecdsa-with-SHA256`-ийг зөвхөн EC P-256 + SHA-256
    үед. **`ExpectedCertificate`** — certificate-choice-ийн гэрчилгээнээс өөрөөр зурсан бол татгалзана.
  - **`ExpiresAt`** — тухайн үед CA session start хариунд хугацаа буцаадаггүй байсан (`sessionID`/`vc`, device-link-д
    token/secret) тул
    sign / cert-choice session-д хүсэлтээс өмнөх цаг + `Config.SignSessionTTL` (анхдагч `DefaultSignSessionTTL` = 600с
    = CA `EID_SIGN_SESSION_TTL_SECONDS`; CA админ 60–1800с болгож болно). `SessionExpiry` туслах. v0.2.2-оос CA (!357) `expiresAt` буцаадаг
    болсон тул SDK түүнийг авна; энэ тооцоолол зөвхөн талбаргүй (хуучин) CA-д.
  - 5 шинэ зам `rpRoutes`-д (live `/.well-known/eid`-д бүгд бий).
  - Хаана: `sign.go`, `certchoice.go`, `validator.go` (precheck → `sessionDone` + `leafOf`), `devicelink.go`, `types.go`,
    `routes.go`, `client.go`, README §3.3.
- Шалгасан: `sign_gaps_test.go` (device-link body/зам/LinkInput байт-ижил, ExpiresAt, cert choice body түлхүүрүүд,
  ValidateCertificateChoice, DigestForSigner linked/document/device-link + буруу оролтод хүсэлт явахгүй,
  ExpectedAlgorithm/ExpectedCertificate). `gofmt`, `go vet ./...`, `go test -race ./...`, `go test -tags contract`
  (live discovery), `GOOS=linux GOARCH=amd64 go build ./...`.

## 0.2.0 — 2026-10-14

- **BREAKING (v0.2.0): `oidc` багц хасагдсан; «eID-ээр нэвтрэх» = `eidlogin.Handler` (net/http) RP-API дээр.** eID-ийн
  OIDC provider (`login.eidmongolia.mn`) хасагдсан (2026-10-14 шийдвэр) тул `oidc/` (client, contract тест) ба README
  §2 OIDC устсан — openid-configuration прод дээр 404 болж `contract` job улаан байсан. Оронд нь Smart-ID RP-үүдийн
  хэв маяг: `eidlogin.New(Config{Client, OnSuccess, CallbackURL, Store?, RateLimit?, ClientIP?, …})`, `/auth/eid/`
  дор mount — `start` (POST qr | push; GET `?mode=web2app` → 302 eID апп, буцах хөтчийн `retScheme`/`retPkg` hint
  UA-аас), `status` (PENDING + секунд тутмын QR / WAIT_CALLBACK / OK / FAILED / EXPIRED), `callback` (Web2App +
  `userChallengeVerifier`). Төлөв серверт (`Store`, анхдагч `NewMemoryStore`), хөтчид HttpOnly cookie
  (`<sessionId>.<binding>`); callback зөвхөн эхлүүлсэн хөтчид (login CSRF); JSON-only POST + `Sec-Fetch-Site`; push-д
  анхдагч 3/мин нэг дугаарт; иргэн (`Identity`) зөвхөн `ValidateAuth`-ийн дараа `OnSuccess`-д. Хариуны хэлбэр TS SDK
  0.14.0-ийн `createEidLogin`-тэй ижил (хөтчийн товч `<eid-login-button>`). `Client.RPName()` нэмэгдсэн.
- Хаана: `eidlogin/eidlogin.go`, `eidlogin/eidlogin_test.go`, `client.go`, `doc.go`, `README.md` §2, `.github/workflows/contract.yml`.
- Шалгасан: `eidlogin` тест — fake RP-API (httptest) БОДИТ ACSP_V2 RSA-PSS гарын үсэг буцааж, `Validator` жинхэнээр
  шалгана: QR / push / Web2App, cookie binding, cookie-гүй callback татгалзах, буруу verifier, хуурамч гарын үсэг,
  flowType зөрөх (relay), CSRF, rate limit, нэг удаагийн OnSuccess. `gofmt`, `go vet ./...`, `go test -race ./...`,
  `GOOS=linux GOARCH=amd64 go build ./...`, `go test -tags contract -run Contract ./...` (live) ногоон.

## 0.1.6 — 2026-10-14

- **OIDC: `mtls_endpoint_aliases` (RFC 8705 §5)** — v0.1.6. `login.` хост mTLS хийдэггүй тул `require_mtls`-тэй RP
  code солиход `login.eidmongolia.mn/oauth2/token` дээр `401 invalid_client` авдаг байв. CA !347 discovery-д
  `mtls_endpoint_aliases.token_endpoint` (`https://rp.eidmongolia.mn/oauth2/token`, RP client cert шаардана) нэмсэн.
  `oidc.Discovery.MTLSEndpointAliases map[string]string`; `oidc.Config.UseMTLSEndpointAliases` (анхдагч false) — true +
  alias байвал token хүсэлт alias руу; alias алга бол `TokenEndpoint` руу буцна; alias https биш бол
  `ErrDiscoveryFailed`. Client cert нь `Config.HTTPClient`-ийн Transport-оор (RP-API-тай ижил). README: «mTLS-тэй RP».
  Хаана: `oidc/oidc.go`, `oidc/oidc_test.go`. TS SDK 0.13.0-тай ижил.
- Шалгасан: `TestMTLSEndpointAliases` — флагтай → alias, флаггүй → `token_endpoint`, alias алга → fallback, `http://`
  alias → `discovery_failed` (token хүсэлт явахгүй). `gofmt`, `go vet ./...`, `go test -race ./...`,
  `GOOS=linux GOARCH=amd64 go build ./...`.

## 0.1.5 — 2026-10-14

Эрхийн төрөл ба эх үүсвэрийн нэр (`rightTypeLabel`, `sourceLabel`, CA !344) — TS SDK 0.12.1-тэй ижил, additive:

- **`RightTypeLabel` / `SourceLabel`** (CA !344, additive) — `Representation.RightTypeLabel`, `Representation.SourceLabel`
  (`GetRepresentations`) ба session-ий `OrgResult.RightTypeLabel` (`OnBehalfOf`; тэнд `Source` байхгүй),
  `json:"…,omitempty"`. Эрхийн төрөл (ADMIN → «Админ» / Administrator, MANAGER → «Гарын үсэг зурагч» / Signatory) ба
  эх үүсвэрийн (REGISTRY → «Улсын бүртгэл» / State registry, MANUAL → «Захирал нэмсэн» / Added by the director) хүнд
  харуулах нэр, CA нэг газраас (`orgrole.RightTypeLabel` / `SourceLabel`, CA `docs/ORG_LOGIN.md` §4а); хэл нь
  `RoleLabel`-тэй ижил (`Config.Language` → `Accept-Language`). Клиент `RightType`/`Source` кодыг өөрөө орчуулахгүй.
  Хуучин CA-д хоосон. README: «RoleLabel / RightTypeLabel / SourceLabel». TS SDK 0.12.1-тэй ижил.
- Шалгасан: `TestRightTypeSourceLabel` (representations / session decode, хуучин хариунд хоосон, omitempty).
  `gofmt`, `go vet`, `go test -race`, `GOOS=linux go build`.

## 0.1.4 — 2026-10-14

Албан тушаалын нэр (`roleLabel`, CA !339) — TS SDK 0.12.0-тэй ижил, additive:

- **`RoleLabel`** (CA !339, additive) — `Representation.RoleLabel` (`GetRepresentations`) ба session-ий
  `OrgResult.RoleLabel` (`OnBehalfOf`), `json:"roleLabel,omitempty"`: албан тушаалын хүнд харуулах нэр, CA нэг газраас
  (`server/internal/orgrole`, CA `docs/ORG_LOGIN.md` §4а) өгнө. `Role` нь машин утга (`ceo` / `founder` / `stakeholder`
  эсвэл MANUAL текст) — клиент өөрөө орчуулахгүй, `RoleLabel`-ийг харуулна. Хуучин CA-д хоосон.
- **`Config.Language`** — дуудлага бүрд `Accept-Language` (`"mn"` | `"en"`); `""` = илгээхгүй (сервер mn). TS SDK
  0.12.0-ийн `language`-тэй ижил.
- Шалгасан: `TestRoleLabel` (representations / session decode, хуучин хариунд хоосон, omitempty), `TestLanguageHeader`
  ("" → header алга, "en", " mn " → "mn"). `gofmt`, `go vet`, `go test -race`, `GOOS=linux go build`,
  `go test -tags contract` (live).

## 0.1.3 — 2026-10-14

Порталын (eid-mongolia-mn !140) SDK шилжилтийн үлдэгдэл — TS SDK 0.11.0-тэй ижил:

- **Validator гинж → `x509.Certificate.Verify`** (аюулгүй байдал, High). Өмнө гинжийг гараар угсардаг байсан тул
  pathLenConstraint, name constraints, завсрын CA-ийн EKU, CA-ийн keyCertSign, үл таних critical extension шалгагддаггүй
  байв (портал өмнө нь x509.Verify-аар шалгадаг байсан — SDK руу шилжихэд регресс). Одоо `Roots` = trust anchor,
  `Intermediates` = `IntermediatesPEM`, `KeyUsages`: auth → clientAuth, sign → emailProtection (CA `ca_profile.go`:
  P-CITIZEN-AUTH = clientAuth+emailProtection, P-CITIZEN-SIGN = emailProtection), `CurrentTime` = leaf-ийн хугацаанд
  хавчсан мөч (`ClockSkew`). `AllowedIssuerSKIs`, `CheckKeyUsage`, revocation hook — хэвээр, Verify-ийн дараа.
  **Зан төлөвийн өөрчлөлт:** EKU-г `CheckKeyUsage`-ээс үл хамааран гинжийн шалгалт шалгана — гарын үсгийн
  (emailProtection-only) гэрчилгээ `ValidateAuth`-д татгалзагдана. certificatePolicies шалгахгүй (Go 1.22) — CA-ийн
  гинжинд policyConstraints / inhibitAnyPolicy алга. Алдааны текстэд subject орохгүй (шалтгааны ангилал л).
- **`Config.PDFMaxBytes`** (`DefaultPDFMaxBytes` = 64 MiB) — `PDF.Document` / `PDF.TokenDocument`; хэтэрвэл
  **`*ResponseTooLargeError`** (`Op`, `Limit`). JSON хариу 4 MiB-ээс хэтэрвэл мөн `*ResponseTooLargeError` (өмнө нь
  таслагдаад задлалтын алдаа болдог байсан).
- **`RepresentationsResponse.Raw`** — `GetRepresentations`-ийн түүхий JSON.
- **USB токены PAdES:** `PDF.TokenPrepare` (multipart, токены SIGN гэрчилгээ + `OnBehalfOf`), `PDF.TokenFinalize`
  (түүхий r||s 64 байт), `PDF.TokenDocument` — CA `docs/PADES_SIGNING.md` §16.5, `TOKEN_CERT.md`. Замууд CA-д бий ч
  `/.well-known/eid`-д алга тул `rpRoutesUndiscovered` (гэрээний тест WARN).
- Шалгасан: бодит гинж (01→02→03→04) ба CA-ийн бодит иргэний AUTH/SIGN (RSA + токены EC) гэрчилгээнүүд Go
  `x509.Verify`-аар амжив (репод оруулаагүй — хувийн мэдээлэлтэй); тест: бодит профайлын хуулбар гинж амжина,
  pathLen / завсрын EKU / CA:false / keyCertSign-гүй / хугацаа дууссан завсрын / буруу root / MDDC дутуу / name
  constraints / үл таних critical extension → татгалзана; 04 ← 03 бодит гэрчилгээ x509.Verify. `gofmt`, `go vet`,
  `go test -race` (1.25 + 1.22), `GOOS=linux go build`, `go test -tags contract` (live).

## 0.1.2 — 2026-10-14

Порталыг (eid-mongolia-mn, MR !140) SDK руу шилжүүлэхэд илэрсэн дутагдлууд — бүгд additive (TS SDK 0.10.0-тэй ижил):

- **`SessionResult.Person`** (CA `person` блок: `FirstName`/`LastName`(эцгийн)/`FamilyName`(ургийн овог), `…En`,
  `CivilID`, `RegNo`, `BirthDate`, `Gender`, `GeID`), **`SessionResult.Raw`** (түүхий JSON), **`TokenCertificate`**
  блок; `PersonMatchesCertificate(person, subject)` — person блок гарын үсэгт ордоггүй тул `PNOMN-<civilId>` тулгалт.
- **`APIError` / `ForbiddenError`: `RetryAfter`** (Retry-After секунд эсвэл HTTP-огноо задалсан) **+ `Header`**;
  `APIError.Retryable()`, кодууд `CodePDFPrepareBusy`, `CodeDocumentPending`, `CodeTSAUnavailable`,
  `CodeLTVUnavailable`, `CodeRateLimited`, `CodeStateUnavailable`, `CodeIssuancePending` (`RetryableCodes`).
  **`Config.PDFTimeout`** (анхдагч `DefaultPDFTimeout` = 80s; өмнө нь тогтмол 60s).
- **`SignOptions.FileName`** → хүсэлтийн `fileName` (CA `NotificationSignRequest.FileName`).
- **`Client.Person`** (PKI_READ): `Certificates`, `Devices`, `Activity(ActivityQuery)`, `Summary`, `Children`.
  **`Client.Token`**: `IssueCertificate` (CA-ийн CSR hash тулгалттай), `CertificateResult`, `VerifyTokenCertificates`,
  `AuthChallenge`, `AuthVerify` (endResult + identity.etsi = гэрчилгээний SERIALNUMBER), `TokenAuthDigest` (TOKEN_AUTH
  тест вектор), `TokenLimitOf`.
- **Validator**: `TrustConfig.AllowedIssuerSKIs` (+ `CitizenIssuingCASKI`), `CheckKeyUsage` (auth → clientAuth,
  sign → nonRepudiation), `SchemeName`; `CheckRevocationStatus` → `good` / `unchecked` / `skipped` (+ алдаа).
- **PII**: `NetworkError.Op` замыг `/etsi/…`, `/document/…` болгож, `Err`-д `*url.Error`-ийн оронд шалтгааныг
  (бүтэн URL-гүй) хадгална; хариу задрахгүй алдааны зам мөн; гэрчилгээний хугацааны алдаа CN биш serial-аар.
- **`AuthenticationError`**: `Code`, `Message`, `Body`, `Header` (CA-ийн 401 vs proxy-ийн 401).
- Гэрээ: `routes.go`-д person ×5, token/certificate ×2; `/token/auth/*` CA-д байгаа ч discovery-д алга тул
  `rpRoutesUndiscovered` (гэрээний тест WARN).
- **Гэрээний шалгалт** (`go test -tags contract`, `.github/workflows/contract.yml` — PR / main / өдөр бүр): SDK-ийн
  RP-API зам бүр live `/.well-known/eid`-д, OIDC утгууд (issuer, ES256, S256, client_secret_basic, `Claims` талбарууд)
  `openid-configuration`-д таарахыг шалгана; SDK хамраагүй discovery замууд WARN. RP-API замууд `routes.go`-д нэг
  газар төвлөрсөн (зан төлөв өөрчлөгдөөгүй). Энгийн `go test` сүлжээгүй хэвээр.
- Шалгасан: `gofmt -l .`, `go vet ./...` (1.25 + 1.22), `go test -race ./...`, `go test -tags contract` (live).

## 0.1.1 — 2026-10-14

demo PDF device-link/push урсгалаас илэрсэн дутагдал — additive:

- **`ValidateSign(r, digest, hash, opts ...ValidateSignOptions)` — `ExpectedFlowType`** (additive: variadic, одоогийн
  дуудлагууд хэвээр хөрвөнө). Өгвөл хариуны `flowType` ЯГ таарах ёстой, эс бөгөөс `ValidateAuth`-тай ижил
  `*ValidationError` (`flowType X ≠ эхлүүлсэн урсгал Y (relay байж болзошгүй)`); нэгээс олон options → `*ValidationError`.
  Сонголтгүй / хоосон бол одоогийн зан. Яагаад: demo PDF device-link/push урсгалд flowType-ийг гараар тулгаж байсан
  (TS SDK 0.9.1-тэй ижил). RAW_DIGEST_SIGNATURE-д `flowType` гарын үсэгт ордоггүй — хариуны тулгалт.
- Шалгасан: `gofmt -l .`, `go vet ./...`, `go test -race ./...`.

## 0.1.0 — 2026-10-14

Анхны хувилбар — TypeScript SDK (`@gerege-systems/eid-mongolia-sdk` 0.8.1)-тэй функциональ ижил, Go idiom, зөвхөн
стандарт сан (Go ≥ 1.22).

- **RP-API client** (`eid.NewClient`): `Auth` (push `NotificationByEtsi/ByDocument`, device link
  `DeviceLinkAnonymous/ByEtsi`; `CallbackURL`, `OnBehalfOf`, алгоритм/hash сонголт), `Sign` (`DigestByEtsi/ByDocument`,
  `TextByEtsi`), `PDF` (PAdES `Prepare` multipart — `Digest` хоёр урсгалд (CA !332), `Interactions` device-link-д, `Document`), `Organization`
  (`GetRepresentations`), `Session` (`Poll`, `WaitForResult`), `ParseSessionResult`. Бүх дуудлага `context.Context`;
  Bearer secret, timeout, `HTTPClient` (mTLS). `ResolveBaseURL` — анхдагч `https://rp.eidmongolia.mn`, хуучин `ca.`
  хост тодорхой алдаа.
- **Төрөлжсөн алдаа** (`errors.As`): `AuthenticationError`, `ForbiddenError{Code}`, `APIError{Status,Body,Code}`,
  `NetworkError{Timeout}` (Unwrap), `SessionFailedError{EndResult}`, `ValidationError`, `DeviceLinkError`;
  `OnBehalfErrorCodes`.
- **Device link v3** (`BuildDeviceLink`, `TickQRDeviceLink`) — HMAC-SHA256 `authCode`, QR `elapsedSeconds`; CA-ийн 15
  golden вектортой байт-ижил. Legacy `/dl?sessionId&vc` оруулаагүй (сервер 2026-10-07-нд хассан).
- **Validator** — гинж (trust anchor = `NationalRootCAPEM`, issuer нэр + AKI/SKI + CA + гарын үсэг + хугацаа),
  хугацаа/`ClockSkew`, `RequiredLevel`, ACSP_V2 / prehashed digest гарын үсэг (`rsassa-pss`, `shaNNNWithRSAEncryption`,
  `ecdsa-with-SHA256` — зөвхөн EC P-256 + SHA-256, TS 0.9.0-тэй ижил), алгоритм ↔ түлхүүрийн төрөл тулгалт, `ExpectedFlowType` /
  `UserChallengeVerifier` (relay хаалт), `SignedCallbackURL`, `CheckRevocation` (OCSP/CRL hook, hard/soft-fail).
  Хариунд `Subject` (`ParseSubject`: GivenName, Surname, CommonName, SerialNumber, Country).
- `DocumentVerified` — татсан PDF-ийн SHA-256 = session-ий `pdf.outSha256` (READY).
- Крипто туслах: `SHA256Base64`, `RandomChallenge`, `InteractionsToBase64` (JS `JSON.stringify`-тай байт-ижил),
  `BuildACSPV2Payload`, `ACSPV2Digest`, `UserChallengeOf`, `VerifyPayloadSignature`, `VerifyPrehashedSignature`.
- **`oidc` багц** — «eID-ээр нэвтрэх»: `Discover` (1 цаг cache, issuer яг тулгалт), `CreateAuthorization`
  (state/nonce/PKCE S256, `Display`), `HandleCallback` (state constant-time, RFC 9207 `iss`, алдааны код, token солих
  `client_secret_basic` RFC 6749 §2.3.1), `VerifyIDToken` (ES256, JWKS cache + танихгүй `kid` нэг refetch, iss / aud /
  azp / exp / iat ±60с / nonce / sub), `Claims`, `PKCEChallenge`, `Error{Code,Description}`.
- Шалгасан: `go vet`, `go test -race` (Go 1.22 + stable CI), staticcheck; TS SDK 0.8.1-тэй санамсаргүй 300 device
  link, 60 ACSP payload/digest, 100 interactions байт-ижил, гарын үсэг хоёр чиглэлд verify.
