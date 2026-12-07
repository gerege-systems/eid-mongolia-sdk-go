# Hybrid xref (/XRefStm) PDF-ийн бүрэн дэмжлэг — төлөвлөгөө (2026-12-07)

Hybrid-reference PDF (ISO 32000-1 §7.5.8.4: xref хүснэгт + trailer /XRefStm) нь хүчинтэй стандарт хэлбэр (Word г.м.).
Одоо iOS/Android/Java зурагч нэгтгэж уншиж гарын үсэг зурдаг, харин CA validator болон Go/TS/.NET SDK татгалздаг тул «зурсан ч хүчингүй» гардаг.

## Шийдвэр
Бүрэн дэмжинэ: манай зурагчийн зурж чадах hybrid PDF бүр хүчинтэй гэж баталгаажна.

## Дүрэм
1. Хүснэгтийг эхэлж, дараа нь /XRefStm урсгалыг (стандартын дарааллаар) нэгтгэнэ.
2. Нэг объект хүснэгт ба урсгалд зөрүүтэй байвал татгалзана (shadow халдлага).
3. Гарын үсгийн дараах incremental update-д /XRefStm-ээр орсон объектыг хүснэгтийн объекттой адил өөрчлөлт гэж үзнэ.
4. /Encrypt татгалзалт хэвээр.

## Алхам
1. ca-eidmongolia-mn: спек `docs/specs/hybrid-xref.md`, validator, нийтлэг тест PDF (01–09).
2. Go, TS, .NET, Java SDK болон eid-mongolia-mobile (platform/server, iOS, Android): ижил дүрэм, ижил тест PDF.
3. Бие даасан аюулгүй байдлын review → CI ногоон → merge → SDK release → портал, demo, billing, desktop, eid.gerege.net, developer шинэчлэх.
