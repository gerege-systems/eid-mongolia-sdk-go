### validate: hybrid-reference PDF (`/XRefStm`) дэмжлэг

- **Өмнө:** classic trailer-т `/XRefStm` бүхий (Word г.м.) PDF-ийг `pades/internal/validate` бүхэлд нь `errPDFSyntax`-аар
  татгалздаг байсан — mobile signer ийм файлд гарын үсэг зурдаг тул «зурсан, дараа нь хүчингүй».
- **Одоо:** CA validator-ийн reference хэрэгжүүлэлтийн 1:1 port (ca-eidmongolia-mn `docs/specs/hybrid-xref.md` R1–R5):
  ISO 32000-1 §7.5.8.4-ийн дагуу хүснэгт эхэлж, хүснэгтэд байхгүй/free дугаарыг xref stream-ээс нийлүүлнэ. Хүснэгт ба
  stream-д ижил дугаар өөр мөрөөр ашиглагдвал, `/XRefStm` файлын гадна/xref stream биш/давхцсан, эсвэл stream-ийн free
  мөр хуучин объект нуувал татгалзана. Гарын үсгийн дараах hybrid хэсгийн мөрүүд хүснэгтийн мөртэй ижил шалгагдана;
  own профайл нэмэгдсэн хэсэгт `/XRefStm`-ийг зөвшөөрөхгүй. `/Encrypt` татгалзалт хэвээр.
- **Яагаад:** Office-ийн hybrid файлууд хүчинтэй боловч shadow (хуучин/шинэ уншигч өөр объект харах) халдлагыг нээхгүй
  байх; CA validator-тэй ижил дүн.
- **Хаана:** `pades/internal/validate/pdfobj.go` (`hybrid`, `xrefStream`), `revisions.go` (`structure`),
  `hybrid_xref_test.go`, `revisions_test.go`, `testdata/hybrid-xref/` (CA-ийн fixture-ийг байт-ижлээр хуулсан + README).
- **Шалгасан:** PR-ийн CI (`test`, `lint`, `fuzz`, `changelog`); локалд зөвхөн `gofmt -l` ба fixture-ийн `cmp`.
