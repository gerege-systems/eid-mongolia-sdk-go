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
