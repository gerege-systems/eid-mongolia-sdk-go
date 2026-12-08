### Removed: `c.Share` / `c.ShareInfo` — гарын үсэгтэй файлыг имэйлээр

- **Өмнө:** `(*Client).Share` (`POST /share`), `(*Client).ShareInfo` (discovery-ийн `share` блок), `ShareRequest`, `ShareResult`,
  `ShareInfo`, `*ShareError`, `ShareErrorCodes`, `Code{FileEmpty,…,ValidatorBusy}`, `ShareReason*`, `ShareRecipient*`,
  `DefaultShareTimeout`.
- **Одоо:** бүгд хасагдсан (breaking, 0.x minor). CA `POST /share`-ийг 2026-12-08-нд бүрэн устгасан (ca-eidmongolia-mn PR #152) —
  дуудвал 404. README §3.8-д тэмдэглэл үлдсэн.
- **Яагаад:** хэрэглэгчийн шийдвэр 2026-12-08 («байлгахгүй, шууд хас»).
- **Хаана:** `share.go`, `share_test.go` (устсан), `routes.go` (`routeShare`), `contract_test.go` (`TestContractShare`),
  `client.go`, README ×3.
- **Шалгасан:** CI (локал test/build ажиллуулаагүй).
