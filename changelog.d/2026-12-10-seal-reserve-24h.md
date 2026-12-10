### seal: `SealForDocument` / `CodeDocIDReserved` — QR тамганы нөөц 24 цаг (7 хоног биш)

- **Өмнө:** `SealForDocument` ба `CodeDocIDReserved`-ийн тайлбар бүртгэгдээгүй docId/revIndex нөөц бусдыг 7 хоног хаана гэж бичсэн байв.
- **Одоо:** нөөц бусдыг 24 цаг (DOC_ID_CONFLICT / DOC_ID_RESERVED) хаана; бүртгэх эрх 7 хоног хэвээр, 24 цагаас хойш
  бүртгэвэл байрлалаа алдсан байж болно. Зөвхөн бичвэр — API, кодын үйлдэл өөрчлөгдөөгүй.
- **Яагаад:** CA 2026-12-10-нд `SealReserveWindow`-ыг 24 цаг болгосон (`SealRegisterWindow` 7 хоног хэвээр;
  ca-eidmongolia-mn `docs/PADES_CLIENT_SIDE.md` §4.3/§4.5).
- **Хаана:** `sealregister.go`.
- **Шалгасан:** `gofmt -l` цэвэр; test/vet — GitHub CI (локал ажиллуулаагүй).
