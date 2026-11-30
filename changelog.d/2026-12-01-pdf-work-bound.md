### Security — PDF work bound for Prepare / SealPDF / SuggestPlacement / ValidatePDF; inline page-tree kids; object-stream header ids

- **Work, not only nodes:** the PDF library re-parses an object on every access through a reference and re-inflates an
  object stream on every member lookup, so the page-tree node bound (#80) still allowed hours of work (a large node
  listed as its own kid; the same node in a large object stream; 65 537 kids naming one large page; a large
  self-referencing `/Parent`; 100 000 dictionaries `/ByteRange 5 0 R` naming one large object in Prepare's signature
  scan and in ValidatePDF). Every reader the SDK builds over a document now goes through `pades/internal/pdfwork`: its
  reads are charged to one budget per SDK operation (Prepare, SuggestPlacement, Complete's DSS revision, ValidatePDF):
  bytes read — reads are cut to 64 bytes so the charge follows what the lexer consumes — plus each object-stream
  lookup's header (`MaxPlain` 64 MiB) and each lookup's whole decoded stream (`MaxStm` 512 MiB); past either,
  `PDF_INVALID`. Measured on the CI runner: a hostile input driven to the plain limit takes 2.3 s, to the
  object-stream limit 1.8 s (instead of hours); legitimate large inputs use at most 13 % / 7 % of the limits (9 MB
  classic document with 9 000 pages, 1 500-page tagged document in object streams, a page with 5 000 `Tf` over fonts
  in a 1 MiB object stream — `work_measure_test.go`). Behaviour change: a document whose one pass over every
  object-stream member costs more than 512 MiB of decoding (CheckStructure allows up to 1 GiB) is refused. The container is recognised by its xref offset, so whitespace or comments before
  `N G obj` do not evade the charge. Everything that touches objects repeatedly reads them through a per-reader cache
  (each indirect object resolved once): the page walk, page geometry, the verify-page scan, the content scan's font and
  XObject lookups, serialize, and the pades-level passes (signature scan, docId rules), which share one reader.
- **Node bound:** 1 + 33 × 65 537 = 2 162 722 nodes per walk (a page is at depth ≤ 32; holds for any fan-out —
  single-kid `/Pages` wrappers are legal).
- **Inline page-tree kids:** a direct `/Page` or `/Pages` dictionary in `/Kids` is `PDF_INVALID` (ISO 32000-1 §7.7.3.2;
  a direct page would have made the widget's page revision overwrite the `/Pages` node holding it).
- **Verify-page scan:** at most 131 072 `/Annots` entries per operation; one more → `PDF_INVALID`.
- **Object-stream header ids (`CheckStructure`, PRECHECKS #2b):** the library takes the first header pair whose id
  matches, the validator and the native SDKs the pair at the xref index. Rejected (`PDF_INVALID`): an integer header id
  < 0, ≥ 2 097 152 or not an int64, a duplicated id, or an xref entry whose header pair is missing or carries another
  number.
- **Where:** `pades/internal/pdfwork`, `pades/internal/core/*`, `pades/{precheck,prepare,suggest,verify,pdfdoc}.go`,
  `pades/internal/validate/{objstm_ids,nesting,extract}.go`. **Tests:** `pades/internal/core/{work,pagetree}_test.go`
  (counters, exact limits, evasion shapes, dense `Tf` page, inline kids), `work_measure_test.go` (CI measurement, `-v`),
  `pades/internal/validate/{objstm_ids,lexer_loop}_test.go`. Verified by PR CI. Golden vectors unchanged.
