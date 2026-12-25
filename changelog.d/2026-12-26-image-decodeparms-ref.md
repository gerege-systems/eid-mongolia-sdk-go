### pades: сканнерын PDF-ийн `/DecodeParms [null 7 0 R]` хэлбэрийг хүлээн авна

- **Өмнө:** `/DecodeParms` массивын аль ч элемент лавлагаа байвал баримтыг `PDF_INVALID` гэж татгалздаг байв. Зарим сканнер
  (Xerox) зургийн толинд `/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 7 0 R]` гэж бичдэг.
- **Одоо:** `/Filter` массивын ижил индекст зургийн кодек (`DCTDecode`, `JBIG2Decode`, `CCITTFaxDecode`, `JPXDecode`) шууд
  нэрээр байвал зөвшөөрнө. `FlateDecode`-ийн элемент, `/Filter` байхгүй эсвэл лавлагаатай, `/Predictor` `/Columns`-ийн
  лавлагаа, xref/object stream хэвээр татгалзагдана. API өөрчлөгдөөгүй.
- **Яагаад:** стандартад зөвшөөрөгдсөн хэлбэр; уншигч эдгээр кодекийг задалдаггүй тул predictor-ийн буфер хуваарилагдахгүй.
- **Хаана:** `pades/internal/validate/nesting.go`, `pades/PRECHECKS.md` 2b.
- **Шалгасан:** `TestCheckStructureImageParmsRef` (23 тохиолдол, 4 SDK-д ижил жагсаалт), CI.
