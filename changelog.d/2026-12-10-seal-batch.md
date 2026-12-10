### seal: `SealBatch` — нэг хүсэлтээр 1…100 digest тамгалах

- **Өмнө:** digest бүрд `Seal` (POST /seal/{orgEtsi}) тусдаа дуудна — олон баримтад олон хүсэлт.
- **Одоо:** `Seal.SealBatch(ctx, org, []SealBatchItem)` → `POST /seal/{orgEtsi}/batch` (CA PR #167, discovery `endpoints.seal.seal_batch`).
  `Signatures[i]` нь `items[i]`-ийн гарын үсэг, гэрчилгээ нэг удаа; гарын үсэг бүрийг хариуны гэрчилгээгээр шалгаж, e-Seal
  профайлыг тулгана. Item бүр `Seal`/`SealForDocument`-тэй ижил дүрмээр (hash, digest урт, docId/revIndex) клиент талд шалгагдана;
  0 эсвэл >100 item сүлжээнд гарахгүй. Нэмэлт: `SealBatchMax`, `CodeSealBatchTimeout` (503 SEAL_BATCH_TIMEOUT).
- **Яагаад:** олон баримтыг нэг дор тамгалахад хүсэлтийн тоо ба хоцролтыг бууруулах (RP-д минутад 300 digest хэвээр).
- **Хаана:** `seal_batch.go`, `routes.go` (`routeSealBatch`), `seal_batch_test.go`, `contract_test.go` (`TestContractSealBatch`),
  README.md / README.en.md / README.zh-CN.md (§Seal).
- **Шалгасан:** локалд ажиллуулаагүй; mock HTTP unit тест (дараалал, шалгалт, 400/403/409/429/503, клиент талын хязгаар) ба
  live discovery-ийн contract тест — GitHub CI.
