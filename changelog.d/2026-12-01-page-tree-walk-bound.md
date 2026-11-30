### Security — bounded /Pages tree walk (Prepare, SealPDF, SuggestPlacement)

- **What:** the `/Pages` tree walk behind `Prepare` / `SealPDF` (default page, visible and invisible widget page) and
  `SuggestPlacement` had a depth limit (32) and a page limit (65 537) but no bound on the number of nodes. A malformed
  page tree — a node listed as its own kid, two nodes listing each other, or a subtree listed many times — expanded to
  2^32 or more nodes from a few objects, so these calls never returned. One shared walker (`core.walkPages`) now
  enters at most 2^18 nodes per walk (the root and every `/Kids` element, whatever its type); one more →
  `PDF_INVALID`. The walk also stops as soon as the page limit or the requested page is reached.
- **Unchanged:** nodes are not deduplicated, so every tree within the bound gives the same result as before — the same
  `/Page` listed twice is still two pages, a non-branching self-reference still stops at depth 32. A tree whose nodes
  have two or more kids stays below 2 × 65 537 nodes up to the page limit. `ValidatePDF` already rejected a repeated
  page-tree reference and is unchanged. Golden vectors unchanged (no new tag).
- **Where:** `pades/internal/core/{suggest,appearance,signature}.go`; `APPEARANCE_SPEC.md` §1, `PLACEMENT_SPEC.md` §1a.
- **Tests:** `pades/internal/core/pagetree_test.go` — self-kid, two-node cycle and a 40-level shared-subtree chain return
  `ErrPDF` from every entry point; same page listed twice (2), non-branching self-kid (32), 2^17 listings of one page
  (stops at 65 537) and a balanced 2 000-page tree keep their results. Verified by PR CI.
