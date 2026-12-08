### pades: signer нь validator-ийн татгалзах xref-тэй PDF-д гарын үсэг зурахгүй (`gerege-systems/pdf` v0.1.6, `StrictXref`)

- **Өмнө:** `pdfwork.Open` нь `gerege-systems/pdf` v0.1.5-аар `/XRefStm`-ийг уншдаггүй (hybrid файлын объектын хагас
  харагдац) бөгөөд validator-ийн татгалзах xref-тэй (`docs/specs/hybrid-xref.md` R1–R8) файлыг нээж, Prepare гарын үсэг зурдаг байв.
- **Одоо:** `gerege-systems/pdf` v0.1.6; signer-ийн суурь уншигч (`core.openIncrementalB` → шинэ `pdfwork.OpenStrict`,
  `StrictXref: true`) validator-ийн xref дүрмээр татгалзах файлыг нээхгүй (Prepare/Seal `PDF_INVALID`), hybrid файл validator-тэй
  ижил объектын хүснэгтээр уншигдана; xref шалгалт файлыг нэг удаа дахин уншина (budget-д тооцно). Validator-ийн уншилт
  (`pdfwork.Open`) strict биш хэвээр — татгалзалтыг өөрийн `openView` шийднэ (CA-тай ижил: `%%EOF`-ийн ард нэмсэн байт =
  modified_after_signing). Сангийн анхдагч унтраалттай хэвээр.
- **Яагаад:** signer-ийн зурж чадах бүхэн validator-т хүчинтэй; validator-ийн татгалзахыг signer татгалзана (TS/.NET/Java SDK-тэй ижил).
- **Хаана:** `go.mod`/`go.sum`, `pades/internal/pdfwork/pdfwork.go` (`OpenStrict`), `pades/internal/core/incremental.go`, `work.go`, `work_encoded_test.go` (strict open-ийн уншилт), `pades/internal/validate/extract.go` (`ExtractBroad`, зөвхөн тест),
  `pades/hybrid_xref_sign_test.go` (fixture 01-ийг SDK signer-ээр зурж own ба broad профайлд valid; README-ийн reject мөр бүрт
  Prepare татгалзана), `testdata/hybrid-xref/` (CA `3d9a73a1`-аас fixture 31 — R9 predictor, README, gen.py байт-ижлээр).
- **Шалгасан:** PR-ийн CI (`test`, `lint`, `fuzz`, `changelog`); локалд зөвхөн `gofmt`.
