### Security — DSS streams whose header points into an object stream are not read

- **What:** `ValidatePDF` (`pades/internal/validate/extract.go` `extractDSS`), the `Complete` DSS revision
  (`pades/internal/core/dss.go`) and the seal stamp lookup (`pades/verify.go` `readStamp`) now skip a stream whose
  dictionary references an object stored inside an object stream, or whose `/Filter` / `/DecodeParms` is (or holds) an
  indirect reference (`pdfwork.StreamGuard`; the library follows those — /Filter array elements, /DecodeParms array
  elements, /Predictor, /Columns — with its own uncached lookups). A DSS entry like that counts as absent evidence
  (revocation may become `revocation_unavailable`, LTV incomplete); the document is not rejected. The guard also refuses
  a `/DecodeParms` predictor (the library allocates 2 × (1 + /Columns) bytes — `/Columns 10^9` was an unrecoverable
  out-of-memory) and an indirect `/Length` whose object costs more than 4 KiB to parse. Only `/Length`, `/Filter` and
  `/DecodeParms` count (a stamp's `/Resources` in an object stream is read as before). The structure pre-check now rejects
  an xref stream whose `/DecodeParms` `/Columns` is not an integer in 1…64 or holds a reference (xref rows are ≤ 24
  bytes; 4–5 in every corpus file), and ANY stream (or dictionary) whose `/DecodeParms` has a `/Columns` that is not a
  direct integer in 1…2^20 or whose `/Predictor` / `/Columns` / array elements are references — the work-budget reader
  (`pdfwork` measure) could open an untyped container named by an xref entry before the library checks `/Type`, and
  `/Columns 10^11` crashed every entry point (Prepare, SuggestPlacement, Complete, SealPDF, ValidatePDF); `measure` now
  decodes only direct `/Type /ObjStm` containers without `/DecodeParms`. Corpus v16 case `dss-ocsp-stream-predictor`.
- **Why:** the library's stream reader resolves those header values with its own uncached lookup — one full
  object-stream member lookup per value per stream (64 entries × 3 arrays × 3 keys), work `CheckStructure` does not
  count. Pointed at the last member of a 22 MiB literal-heavy object stream it ran ~9 s to the work budget before
  `PDF_INVALID`. eID's writers emit a direct `/Length`; header values that are plain indirect objects outside object
  streams (`/Length 12 0 R`) are still read.
- **Checked:** PR CI (no local runs) — `TestExtractDSSStreamHeaderGuardContract` (192 hostile streams: work counter and time
  assertion for /Length, /Filter and /DecodeParms into an object stream — directly, through plain indirect dictionaries
  and arrays, two hops deep — plus the unguarded cost logged; direct, classic-indirect `/Length` and direct
  `/Filter /FlateDecode` still read), `TestStreamGuardDecisions`, `TestCheckStructureXrefPredictorColumns`,
  `TestCheckStructureStreamPredictorColumns`, `TestPredictorColumnsEntryPoints`,
  `TestAppendDSSGuardedOldStream`, `TestReadStampStreamGuard`.
