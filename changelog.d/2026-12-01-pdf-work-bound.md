### Security — PDF work bound for Prepare / SealPDF / SuggestPlacement; object-stream header ids

- **Work, not only nodes:** the PDF library re-parses an object on every access through a reference and re-inflates an
  object stream on every member lookup, so the page-tree node bound (#80) still allowed hours of work: a 9 MB node
  listed as its own kid, the same node inside a large object stream, 65 537 kids naming one large page, a large
  self-referencing `/Parent` read for every page's geometry. Every core operation now (1) reads the page tree, page
  geometry (`/Parent` inheritance) and the verify-page scan through a per-operation object cache — each indirect object
  is parsed once — and (2) charges every byte the library reads, plus a whole decoded object stream per member lookup,
  to a 1 GiB work limit (`PDF_INVALID` past it) that also covers every other path (content scan, DSS, verify page).
- **Node bound corrected:** 1 + 33 × 65 537 = 2 162 722 nodes per walk (a page is at depth ≤ 32, so a tree whose nodes
  all lead to pages has at most 33 × 65 537 nodes up to the page limit, whatever the fan-out — single-kid `/Pages`
  wrappers are legal; the 2^18 bound of #80 assumed two or more kids). `APPEARANCE_SPEC.md` §1, `PLACEMENT_SPEC.md` §1a.
- **Verify-page scan:** at most 131 072 `/Annots` entries over all trailing verify pages per operation (was up to
  10 000 × 65 537); one more → `PDF_INVALID`.
- **Object-stream header ids (`CheckStructure`, PRECHECKS #2b):** the library takes the first header pair whose id
  matches, the validator and the native SDKs the pair at the xref index — a header could make Prepare sign a different
  object than an index-based viewer shows. Rejected (`PDF_INVALID`): an integer header id < 0, ≥ 2 097 152 or not an
  int64 (uint32 truncation), a duplicated id, or an xref entry whose header pair is missing or carries another number.
- **Where:** `pades/internal/core/{work,incremental,suggest,appearance,signature,occupancy}.go`,
  `pades/internal/validate/{objstm_ids,nesting}.go`. **Tests:** `pades/internal/core/work_test.go` (resolve and byte
  counters for the large self-kid, the object-stream self-kid, 65 537 kids → one large page, the large self `/Parent`
  under SuggestVisible; work limit exactly met vs one byte less; 2 162 722 vs 2 162 723 nodes; 131 072 vs 131 073
  annotations; cache = library; a 1 500-page tagged document in object streams), `pades/internal/validate/objstm_ids_test.go`.
  Verified by PR CI. Golden vectors unchanged.
