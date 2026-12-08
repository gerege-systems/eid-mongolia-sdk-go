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
