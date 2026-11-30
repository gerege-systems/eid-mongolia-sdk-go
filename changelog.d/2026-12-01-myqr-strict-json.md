### Security — «Миний QR»: хатуу JSON (`VerifyQRPresentation`)

- **Юу:** presentation JWS-ийн JSON-ийг Swift / Kotlin / Java / .NET SDK-ийн хатуу задлагчтай ижил дүрмээр шалгана:
  - хос үүсгээгүй UTF-16 surrogate escape (`\ud800`, `\udc00` …) хаана ч хүлээн авагдахгүй — өмнө нь encoding/json үүнийг
    чимээгүй U+FFFD болгодог байв. Уншдаг мөрөнд тухайн байрлалын код (`fields` / `data` / `source` → `QR_DATA_INVALID`,
    claim → `QR_CLAIMS_INVALID`, header → `QR_HEADER_INVALID`), уншдаггүй (үл мэдэх claim-ийн нэр / утга, ямар ч гүнд) →
    claim-уудыг шалгасны дараа `QR_JWS_MALFORMED`;
  - header / payload-ийн массив / объектын үүр ≤ 64 (гадна объект орно; өмнө нь encoding/json-ийн 10000);
  - `data.fields`-ийн түлхүүр CA-ийн `checkMyQRKey`-тэй ижил — U+FFFD (шууд эсвэл escape) хориотой.
- **Яагаад:** SDK бүр ижил байт дээр ижил шийдвэр гаргах (бусад SDK энэ гурвыг аль хэдийн татгалздаг); RP-ийн код
  `QRPresentation.JWS`-ийг өөр хэлний JSON уншигчаар дахин уншихад алдаа гаргах оролтыг хүлээн авахгүй. Иргэний гарын үсэгтэй
  JWS шаардлагатай тул гаднын халдагч үүнийг ашиглах боломжгүй байсан — ангилал нь parser-ийн зөрүү.
- **Хаана:** `qr.go` (`jsonObject`, `jsonString`, `jsonDepthOK`, `jsonLoneSurrogate`, `verifyQR`, `parseQRData`); тест
  `qr_strict_test.go`. CA-ийн гаргадаг хэлбэрийн presentation (`composeMyQR`: header яг alg/typ/x5c, Go encoding/json,
  кирилл / emoji / HTML escape) өмнөх шигээ хүлээн авагдана (`TestQRVectors`, `TestQRVectorsFile`). Нийтийн API өөрчлөгдөөгүй.
- **Шалгасан:** PR CI (`go test -race`, Go 1.25 / stable, staticcheck). Локалд зөвхөн `gofmt -l`.
