# Prepare-ийн «хөнгөн» шалгуур (pades-client/1)

Native SDK-ууд (TS, Swift, Kotlin, C#) нь бүрэн revision validator-гүй; `prepare` нь **яг энэ** шалгуурыг энэ дарааллаар
хэрэглэнэ. Go reference (`pades/precheck.go`, `Prepare`) ч мөн адил — validator зөвхөн `Verify` ба Go-ийн `Complete`-ийн
self-validation-д. Алдааны код нь эхний унасан алхмынх.

| # | Шалгалт | Код |
|---|---|---|
| 1 | `len(pdf) > 10 223 616` (10 MiB − 256 KiB) | `PDF_TOO_LARGE` |
| 2 | эхний 5 байт `%PDF-` биш | `PDF_INVALID` |
| 2a | (v4) массив/толийн давхарлалт > 256 — объект задлагдаж эхэлж болох бүх цэгээс (`obj`/`trailer` түлхүүр үгийн дараа, FlateDecode `/Type /ObjStm`-ийн толгойн offset бүрээс — задлагчийн нэгэн адил бүхэл бус offset = 0, сөрөг ба int64 wrap-тай `first+off`) эхний объектын гүн; Go: `validate.CheckStructure` (README «Итгэлгүй PDF»). Задлагч нь давхарлалтыг рекурсгүй/хязгаартай задалдаг native SDK ч ижил кодыг буцаана (golden `deep-nesting*`) | `PDF_INVALID` |
| 2b | (v0.8.0) xref/ObjStm-ийн бүтэц: trailer эсвэл xref stream-ийн `/Size` > 2 097 152; ObjStm доторх объектын агуулагч stream нь өөрөө ObjStm-д (өөрийгөө агуулах мөчлөг орно); ObjStm-ийн толгойн (`/Length`, `/Filter`, `/DecodeParms`, `/N`, `/First`, `/Extends`) лавлагаа ObjStm доторх объект руу; `/Extends` мөчлөг эсвэл > 64 гинж (ISO 32000-1 §7.5.7 — хууль ёсны баримтад гардаггүй). xref-ийн заасан ObjStm-ийн толгойд бүхэл дугаар < 0, ≥ 2 097 152 (uint32 тайрал) эсвэл давхардсан, мөн xref-ийн мөр (объект n, индекс i)-ийн i-р хос алга эсвэл дугаар нь n биш (Go уншигч эхний таарсан дугаараар, validator/native индексээр уншдаг тул өөр объект уншигдана). Аливаа толийн `/DecodeParms`: `/Columns` шууд бүхэл 1…2^20 биш; `/Predictor`, `/Columns` лавлагаа; массивын лавлагаа элемент — `/Filter` массивын ижил индекст `DCTDecode`, `JBIG2Decode`, `CCITTFaxDecode`, `JPXDecode` шууд нэрээр байвал л зөвшөөрнө (сканнерын `/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 7 0 R]`). Go: `validate.CheckStructure` (digitorus-ийн мөчлөгийн рекурс → `fatal error: stack overflow`, /Size → хязгааргүй давталт) | `PDF_INVALID` |
| 3 | signerCert DER задрахгүй; нийтийн түлхүүр RSA эсвэл ECDSA биш | `SIGNER_INVALID` |
| 4 | шифрлэлт: trailer (эсвэл xref stream толь)-д `/Encrypt` байна. Задлагч баримтыг нээж чадахгүй үед файлын байтаас `/Encrypt <int> <int> R` эсвэл шууд толь `/Encrypt <<` (regex `/Encrypt(?:\s+\d+\s+\d+\s+R|\s*<<)`; `/EncryptMetadata` тооцогдохгүй) олдвол мөн шифрлэгдсэн | `PDF_ENCRYPTED` |
| 5 | задрахгүй (xref/trailer, `/Root` толь биш) | `PDF_INVALID` |
| 6 | гарын үсгийн объект = сүүлийн revision-ий xref-ээр хүрэх ШУУД БУС объект бүрээс `/ByteRange` **ба** `/Contents` хоёулаа бүхий толь. Тоо = 0 бол шинэ баримт (`revIndex = 1`, verify хуудас нэмэгдэж болно) | — |
| 7 | тоо ≥ 16 | `PDF_TOO_MANY_SIGNATURES` |
| 8 | гарын үсэг бүр (объектын дугаарын өсөхөөр): `/ByteRange` = 4 бүхэл `[0 a b c]`, `a > 0`, `b > a + 1`, `c ≥ 0`, `b + c ≤ len`; `pdf[a] = '<'`, `pdf[b-1] = '>'`; `pdf[0 : b+c]`-ийн төгсгөлийн CR/LF-ийг хассаны дараа `%%EOF`-оор төгсөнө (гарын үсэг revision-ий төгсгөл хүртэл); `pdf[a+1 : b-1]` тэгш урттай hex; тайлсан байтын **эхний ASN.1 SEQUENCE элемент** (тэг дүүргэлт хаягдана) нь CMS SignedData, SignerInfo яг 1, signer cert CMS-ийн certificates-д; гарын үсэг криптограф хүчинтэй: `messageDigest` = hash(`pdf[0:a] ‖ pdf[b:b+c]`) (SignerInfo-ийн digestAlgorithm) ба signedAttrs (DER SET) дээрх гарын үсэг signer-ийн түлхүүрээр (RSA PKCS#1 v1.5 / ECDSA) шалгагдана. Гинж, цуцлалт, хугацаа ШАЛГАХГҮЙ | `PDF_PRIOR_SIGNATURE_INVALID` |
| 9 | DocMDP түгжээ: Catalog `/Perms /DocMDP` толь, эсвэл (6)-ийн аль нэг гарын үсгийн толийн `/Reference` массивын мөр (`/TransformMethod` нь `/DocMDP` эсвэл байхгүй) `/TransformParams /P 1` | `PDF_LOCKED` |
| 10 | гарын үсэг бүр: `/SubFilter /ETSI.CAdES.detached` **ба** signer cert-ийн олгогч нь eID-ийн олгогч CA (шигтгэсэн 04 `eID Mongolia Issuing CA`, 05 `eID Mongolia Organization Issuing CA`, мөн одоогийн signerCert-ийн олгогч = `chain[0]`) — issuer DN байт тэнцүү ба cert-ийн гарын үсэг тэр CA-ийн түлхүүрээр хүчинтэй — **ба** SignerInfo-ийн unsignedAttrs-д `id-aa-signatureTimeStampToken` (1.2.840.113549.1.9.16.2.14) **ба** эцсийн Catalog-д `/DSS` толь | `PDF_FOREIGN_SIGNATURE` |

`revIndex = (6)-ийн тоо + 1`. Гарын үсэгтэй баримтад verify хуудас **нэмэгдэхгүй**. docId — APPEARANCE_SPEC.md §6.6
(golden v13): гарын үсэгтэй баримтад (1) `/Subtype /Link` annotation-ийн `/A /URI` = `https://ca.eidmongolia.mn/verify/<lowercase
UUID>` (эхнийх нь), (2) эс бөгөөс #8–#10-аар шалгасан **e-Seal** гарын үсгийн (иргэнийх хэзээ ч биш; шууд бус `/V`, гарын үсэг бүрт ганц widget, маркерын rev =
байрлал) хамгийн
эрт зурсан `/EIDVerify` тэмдэгтэй дардасных (`docIdFromStamps`; задлах алдаа → `PDF_INVALID`); олдсон docId-тай
`opts.docId` зөрвөл → `REQUEST_INVALID` (үл харагдах гарын үсэгт ч); (3) эс бөгөөс `opts.docId`; (4) эс бөгөөс хоосон —
гарын үсэгтэй баримтад санамсаргүй docId ҮҮСГЭХГҮЙ, QR зурах гарын үсэг тэгвэл `REQUEST_INVALID` (өмнөхтэй ижил).
Гарын үсэггүй баримтад `opts.docId`, эс бөгөөс санамсаргүй (өөрчлөгдөөгүй).

**Validator-тэй нийцэл.** Go-ийн `Complete` эцэст нь CA-ийн шалгагчаар бүх гарын үсгийг `valid` + `PAdES-BASELINE-LT`
байхыг шаарддаг (PROFILE.md). #8–#10 нь түүний бүтцийн/криптограф хэсгийг (integrity, CAdES, eID олгогч, timestamp,
DSS) урьдчилан барина — иргэн зурсны дараа унахаас сэргийлнэ. Golden `quartz-pdf13-second` ба `*-nopage-second`
(өмнөх eID B-LT гарын үсэгтэй) нь хоёулаа (#8–#10 ба validator) давж, `stamped-foreign` (adbe.pkcs7.detached, timestamp/DSS-гүй)
нь #10-оор унана.

**Хөнгөн шалгуурт ОРОХГҮЙ** (Go validator, CA-ийн бүртгэл хариуцна): гинжийн итгэл, цуцлалт, timestamp-ийн итгэл, гарын үсгийн
дараах өөрчлөлтийн ангилал (revisions.go), LTV бүрэн эсэх, CA-ийн бүртгэлтэй эсэх (`POST /pdf/signatures` → 409).

Golden: `testdata/golden/manifest.json`-ийн `stamped-foreign` (#10), `encrypted` (#4), Go тест `TestPrepareRejects`,
`TestDocMDPLocked` (#9: /Perms ба /Reference).
