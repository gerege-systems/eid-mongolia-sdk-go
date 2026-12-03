### Docs — no reference to the CA's `/v3/validate/pdf`

- **What:** READMEs (mn, en, zh-CN) and the godoc of `pades.ValidatePDF`, `pades.Report`, the `KeyMedium*` constants and
  `CodePDFNoSignature` no longer point RPs to the CA's `POST /v3/validate/pdf`; `ValidatePDF` is described on its own.
- **Why:** the CA removed the public endpoint on 2026-12-03.
- **Scope:** docs/comments only — no code, API or version change.
- **Checked:** diff review, `gofmt -l`, `git grep validate/pdf` (remaining: internal/test notes, APPEARANCE_SPEC
  compatibility history, CHANGELOG).
