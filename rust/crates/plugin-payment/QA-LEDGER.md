# QA Ledger — samp-payment Rust (Fase 8 P1)

Port Rust dari samp-payment C++ v0.1.0 (NathanKanaeru/samp-payment,
MIT, karya Farhan). Native/forward nama+signature persis `.inc` asli:
**34 native (PAY_ 18 + QRIS_ 16) / 10 forward (5+5)**.

## Bukti test (27 Des 2026)

`cargo test -p plugin-payment --offline`: **78 passed, 0 failed**.

| Area | Test | Bukti |
|---|---|---|
| Core status machine/idempotency/validasi/order id | 15 | matriks transisi 7×7, paid sekali, amount binding |
| Config precedence payment<qris<env | 9 | default persis payment.cfg.example |
| Midtrans+Xendit semua method | 17 | mock Http, fixture asli, header/body/parse/status mapping |
| PayPal+Stripe+NOWPayments | 11 | OAuth, capture otomatis, form Stripe, crypto address |
| QR encoder EC-L | 7 | hash matrix payload EMV 217 char identik encoder C++ (`0xb07cff1ddc424a8d`), 9 kasus cross-check identik |
| Crypto SHA/HMAC | 5 | vektor NIST + RFC 4231 |
| HTTP client | 7 | chunked, redirect tak diikuti, TLS |
| Webhook verify+parse+listener | 7 | signature fixture asli valid, tamper 401, routing 404/405 |

## BELUM TERBUKTI (gerbang Farhan / key live)

- Live sandbox Rust build vs Midtrans/PayPal/Stripe (versi C++ sudah
  terbukti live 24 Des; Rust butuh key sandbox Farhan untuk bukti setara).
- Xendit + NOWPayments live (key belum ada, sama seperti C++).
- Webhook publik live semua provider.
- Windows cdylib live + client asli scan QR (R6).
- Regresi deploy 7778 dengan plugin static (batch regresi berikutnya).

## Backward compatible

`.inc` disalin apa adanya dari repo asli (`pawn/payment.inc`,
`pawn/qris.inc`, `pawn/qris_textdraw.inc`); gamemode lama tidak
berubah. Config `payment.cfg`/`qris.cfg` + env `PAY_*`/`QRIS_*`
sama persis. Order id format sama. QR matrix identik bit-per-bit.
