//! Inti plugin-payment: model invoice, store, mesin status, validasi.
//!
//! Perilaku meniru samp-payment asli (`src/qris_core.hpp` +
//! `src/manager.cpp` di repo samp-qris): transisi status tidak pernah
//! mundur, status final tidak ditimpa status basi, callback paid hanya
//! menyala sekali, dan jumlah terbayar yang dilaporkan provider harus
//! sama persis dengan jumlah invoice (amount binding).
//!
//! Batas sesi QR textdraw (QRIS_TD_MAX_ACTIVE + antrean) BUKAN di sini;
//! itu urusan `.inc` di sisi Pawn, sama seperti aslinya.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::types::{Provider, Status};

/// Batas jumlah QRIS dalam IDR (minor = rupiah, eksponen 0).
pub const QRIS_MIN_AMOUNT: i64 = 1_500;
pub const QRIS_MAX_AMOUNT: i64 = 10_000_000;

/// Method QRIS pada API generik PAY_ (`PAY_METHOD_QRIS`).
pub const METHOD_QRIS: i32 = 0;

/// Prefix order id bawaan, sama seperti `order_prefix` config asli.
pub const ORDER_PREFIX: &str = "QRIS-";

/// Expiry bawaan bila pemanggil dan config sama-sama tidak memberi nilai.
pub const DEFAULT_EXPIRY_SECONDS: u32 = 900;

/// Satu invoice/pembayaran. `id` diisi [`Store::create`] (mulai 1);
/// field lain diisi pemanggil, hasil provider (instruksi/QR/URL) boleh
/// dilengkapi sesudahnya lewat [`Store::get_mut`].
#[derive(Debug, Clone)]
pub struct Invoice {
    pub id: i32,
    pub player_id: i32,
    /// Jumlah dalam minor unit `currency` (IDR: rupiah utuh).
    pub amount_minor: i64,
    pub currency: String,
    pub provider: Provider,
    /// `PAY_METHOD_*` (0 = QRIS).
    pub method: i32,
    /// Kode channel provider (bank, wallet, store, ticker crypto...).
    pub channel: String,
    /// Metadata gamemode (mis. nama akun).
    pub reference: String,
    pub description: String,
    /// Id unik buatan plugin yang dikirim ke provider.
    pub order_id: String,
    pub status: Status,
    /// `PAY_INSTR_*`.
    pub instruction_type: i32,
    pub instruction_value: String,
    pub instruction_label: String,
    pub checkout_url: String,
    pub qr_string: String,
    pub qr_url: String,
    /// Id internal provider untuk status/cancel/refund (capture id dll).
    pub provider_ref: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds; 0 = tidak diketahui.
    pub expires_at: i64,
    /// Latch idempotency: callback paid sudah pernah menyala.
    pub paid_fired: bool,
}

impl Default for Invoice {
    fn default() -> Self {
        Self {
            id: 0,
            player_id: -1,
            amount_minor: 0,
            currency: "IDR".to_string(),
            provider: Provider::Midtrans,
            method: METHOD_QRIS,
            channel: String::new(),
            reference: String::new(),
            description: String::new(),
            order_id: String::new(),
            status: Status::None,
            instruction_type: 0,
            instruction_value: String::new(),
            instruction_label: String::new(),
            checkout_url: String::new(),
            qr_string: String::new(),
            qr_url: String::new(),
            provider_ref: String::new(),
            created_at: 0,
            expires_at: 0,
            paid_fired: false,
        }
    }
}

impl Invoice {
    /// Latch paid sekali jalan: `true` hanya pada panggilan pertama.
    /// Hanya latch-nya; perubahan status lewat [`Invoice::apply_status`]
    /// atau [`Store::apply_status`] (yang memakai latch ini).
    pub fn mark_paid(&mut self) -> bool {
        if self.paid_fired {
            false
        } else {
            self.paid_fired = true;
            true
        }
    }

    /// Terapkan status dari webhook/polling. `paid_amount_minor` `None`
    /// berarti provider tidak melaporkannya; bila ada, harus sama persis
    /// dengan `amount_minor` atau update ditolak tanpa mengubah status.
    pub fn apply_status(&mut self, new: Status, paid_amount_minor: Option<i64>) -> ApplyOutcome {
        if let Some(paid) = paid_amount_minor {
            if paid != self.amount_minor {
                return ApplyOutcome::AmountMismatch;
            }
        }
        if !transition(self.status, new) {
            // Webhook duplikat/replay atau status basi: abaikan diam-diam.
            return ApplyOutcome::Ignored;
        }
        let old = self.status;
        self.status = new;
        let fire_paid = new == Status::Paid && self.mark_paid();
        ApplyOutcome::Applied { old, fire_paid }
    }
}

/// Hasil [`Invoice::apply_status`] / [`Store::apply_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Transisi sah dan diterapkan. `fire_paid` true tepat sekali,
    /// saat pertama kali masuk Paid — di situlah callback paid menyala.
    Applied { old: Status, fire_paid: bool },
    /// Transisi tidak sah (duplikat/basi/final): tidak ada perubahan.
    Ignored,
    /// Jumlah terbayar tidak sama dengan invoice: ditolak.
    AmountMismatch,
    /// Id tidak dikenal (hanya dari [`Store::apply_status`]).
    UnknownInvoice,
}

/// Mesin status, persis `CanTransition` asli: tidak pernah mundur.
/// None -> Pending/Failed (hasil create), Pending -> Paid/Expired/
/// Cancelled/Failed, Paid -> Refunded saja; Expired/Cancelled/Failed/
/// Refunded final. Transisi ke status yang sama tidak sah (duplikat).
pub fn transition(old: Status, new: Status) -> bool {
    if old == new {
        return false;
    }
    match old {
        Status::None => matches!(new, Status::Pending | Status::Failed),
        Status::Pending => matches!(
            new,
            Status::Paid | Status::Expired | Status::Cancelled | Status::Failed
        ),
        Status::Paid => new == Status::Refunded,
        Status::Expired | Status::Cancelled | Status::Failed | Status::Refunded => false,
    }
}

/// Store invoice dalam memori, diindeks id dan order_id.
#[derive(Debug, Default)]
pub struct Store {
    by_id: HashMap<i32, Invoice>,
    by_order: HashMap<String, i32>,
    next_id: i32,
}

impl Store {
    pub fn new() -> Self {
        Self {
            by_id: HashMap::new(),
            by_order: HashMap::new(),
            next_id: 1,
        }
    }

    /// Masukkan invoice, kembalikan id barunya (mulai 1, naik terus).
    /// `order_id` kosong dibuatkan format asli; `order_id` yang sudah
    /// dipakai invoice lain diganti yang unik. `created_at` 0 diisi
    /// waktu sekarang; `expires_at` dibiarkan apa adanya.
    pub fn create(&mut self, mut inv: Invoice) -> i32 {
        if inv.order_id.is_empty() || self.by_order.contains_key(&inv.order_id) {
            loop {
                let candidate = make_order_id(ORDER_PREFIX);
                if !self.by_order.contains_key(&candidate) {
                    inv.order_id = candidate;
                    break;
                }
            }
        }
        if inv.created_at == 0 {
            inv.created_at = now_unix_secs();
        }
        let id = self.next_id;
        self.next_id += 1;
        inv.id = id;
        self.by_order.insert(inv.order_id.clone(), id);
        self.by_id.insert(id, inv);
        id
    }

    pub fn get(&self, id: i32) -> Option<&Invoice> {
        self.by_id.get(&id)
    }

    pub fn get_mut(&mut self, id: i32) -> Option<&mut Invoice> {
        self.by_id.get_mut(&id)
    }

    pub fn by_order_id(&self, order_id: &str) -> Option<&Invoice> {
        self.by_order
            .get(order_id)
            .and_then(|id| self.by_id.get(id))
    }

    pub fn by_order_id_mut(&mut self, order_id: &str) -> Option<&mut Invoice> {
        let id = *self.by_order.get(order_id)?;
        self.by_id.get_mut(&id)
    }

    /// Terapkan status ke invoice `id`; lihat [`Invoice::apply_status`].
    pub fn apply_status(
        &mut self,
        id: i32,
        new: Status,
        paid_amount_minor: Option<i64>,
    ) -> ApplyOutcome {
        match self.by_id.get_mut(&id) {
            Some(inv) => inv.apply_status(new, paid_amount_minor),
            None => ApplyOutcome::UnknownInvoice,
        }
    }

    /// Invoice berstatus Pending, urut id (untuk polling fallback).
    pub fn pending(&self) -> Vec<&Invoice> {
        let mut out: Vec<&Invoice> = self
            .by_id
            .values()
            .filter(|inv| inv.status == Status::Pending)
            .collect();
        out.sort_by_key(|inv| inv.id);
        out
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

/// Order id unik format asli: `{prefix}{epoch_ms}-{counter}-{rand:08x}`,
/// dipotong 50 char (batas Midtrans; charset `[A-Za-z0-9-_]` selama
/// prefix-nya sendiri begitu). Keunikan ditopang counter proses.
pub fn make_order_id(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ms = now.as_millis() as u64;
    // xorshift64* dari nanos+counter+pid; cukup untuk suffix acak,
    // bukan untuk keperluan kriptografi.
    let mut x = (now.as_nanos() as u64)
        ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (std::process::id() as u64).rotate_left(32)
        | 1;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    let rand = x.wrapping_mul(0x2545_F491_4F6C_DD1D) & 0xffff_ffff;
    let mut id = format!("{prefix}{ms}-{counter}-{rand:08x}");
    id.truncate(50);
    id
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Validasi jumlah QRIS legacy (`QRIS_Create`): 1500..=10.000.000 IDR.
pub fn validate_qris_amount(amount_minor: i64) -> Result<(), &'static str> {
    if (QRIS_MIN_AMOUNT..=QRIS_MAX_AMOUNT).contains(&amount_minor) {
        Ok(())
    } else {
        Err("amount out of QRIS range 1500..=10000000")
    }
}

/// Validasi pembayaran generik PAY_: jumlah > 0 dan currency dikenal
/// (3 huruf ISO 4217 dari daftar asli; huruf kecil/tidak dikenal
/// ditolak, sama seperti `CurrencyExponent` asli). QRIS+IDR lewat API
/// generik tetap kena batas QRIS, sama seperti `CreatePayment` asli.
pub fn validate_payment(
    amount_minor: i64,
    currency: &str,
    method: i32,
) -> Result<(), &'static str> {
    if amount_minor <= 0 {
        return Err("amount must be > 0");
    }
    if currency_exponent(currency).is_none() {
        return Err("unknown currency");
    }
    if method == METHOD_QRIS && currency == "IDR" {
        return validate_qris_amount(amount_minor);
    }
    Ok(())
}

/// Expiry efektif: permintaan 0 berarti pakai default config; default
/// config 0 berarti [`DEFAULT_EXPIRY_SECONDS`].
pub fn resolve_expiry_seconds(requested: u32, config_default: u32) -> u32 {
    if requested > 0 {
        requested
    } else if config_default > 0 {
        config_default
    } else {
        DEFAULT_EXPIRY_SECONDS
    }
}

/// Amount binding: jumlah terbayar yang dilaporkan provider (bila ada)
/// harus sama persis dengan jumlah invoice.
pub fn amount_matches(inv: &Invoice, paid_amount_minor: Option<i64>) -> bool {
    paid_amount_minor.map_or(true, |paid| paid == inv.amount_minor)
}

/// Currency binding: currency yang dilaporkan provider (bila ada dan
/// tidak kosong) harus sama dengan currency invoice.
pub fn currency_matches(inv: &Invoice, reported: Option<&str>) -> bool {
    match reported {
        None | Some("") => true,
        Some(cur) => cur == inv.currency,
    }
}

/// Eksponen minor unit ISO 4217 untuk currency yang diterima, persis
/// daftar asli. `None` = tidak dikenal/ditolak.
pub fn currency_exponent(currency: &str) -> Option<u32> {
    Some(match currency {
        "IDR" | "JPY" | "KRW" | "VND" | "CLP" => 0,
        "USD" | "EUR" | "GBP" | "SGD" | "MYR" | "AUD" | "PHP" | "THB" | "INR" | "BRL" | "MXN"
        | "CAD" | "NZD" | "HKD" | "TWD" | "CNY" | "PLN" | "SEK" | "NOK" | "DKK" | "CHF" | "ZAR"
        | "AED" | "SAR" | "TRY" | "RUB" | "UAH" | "CZK" | "HUF" => 2,
        "KWD" | "BHD" | "OMR" => 3,
        _ => return None,
    })
}

/// Format minor unit jadi string desimal ("10000" IDR, "10.50" USD).
/// Currency tidak dikenal memakai eksponen 2, sama seperti aslinya.
pub fn format_minor(minor: i64, currency: &str) -> String {
    let exp = currency_exponent(currency).unwrap_or(2) as usize;
    let neg = minor < 0;
    let digits = minor.unsigned_abs().to_string();
    if exp == 0 {
        return if neg { format!("-{digits}") } else { digits };
    }
    let padded = if digits.len() <= exp {
        format!("{:0>width$}", digits, width = exp + 1)
    } else {
        digits
    };
    let split = padded.len() - exp;
    format!(
        "{}{}.{}",
        if neg { "-" } else { "" },
        &padded[..split],
        &padded[split..]
    )
}

/// Parse string desimal jadi minor unit; presisi berlebih ditolak.
pub fn parse_minor(s: &str, currency: &str) -> Option<i64> {
    let exp = currency_exponent(currency)? as usize;
    if s.is_empty() {
        return None;
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty() || frac.len() > exp {
        return None;
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut digits = whole.to_string();
    digits.push_str(frac);
    for _ in frac.len()..exp {
        digits.push('0');
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Status; 7] = [
        Status::None,
        Status::Pending,
        Status::Paid,
        Status::Expired,
        Status::Cancelled,
        Status::Failed,
        Status::Refunded,
    ];

    fn invoice(amount_minor: i64) -> Invoice {
        Invoice {
            player_id: 7,
            amount_minor,
            ..Invoice::default()
        }
    }

    #[test]
    fn transition_matrix_matches_original() {
        // Baris = dari, kolom = ke, urutan ALL. Persis CanTransition asli:
        // None->{Pending,Failed}, Pending->{Paid,Expired,Cancelled,Failed},
        // Paid->{Refunded}, sisanya final; ke diri sendiri selalu tidak sah.
        let expected: [[bool; 7]; 7] = [
            [false, true, false, false, false, true, false], // None
            [false, false, true, true, true, true, false],   // Pending
            [false, false, false, false, false, false, true], // Paid
            [false; 7],                                      // Expired
            [false; 7],                                      // Cancelled
            [false; 7],                                      // Failed
            [false; 7],                                      // Refunded
        ];
        for (i, &old) in ALL.iter().enumerate() {
            for (j, &new) in ALL.iter().enumerate() {
                assert_eq!(
                    transition(old, new),
                    expected[i][j],
                    "transition({old:?}, {new:?})"
                );
            }
        }
    }

    #[test]
    fn final_status_not_overwritten_by_stale_update() {
        let mut store = Store::new();
        let id = store.create(invoice(10_000));
        assert_eq!(
            store.apply_status(id, Status::Pending, None),
            ApplyOutcome::Applied {
                old: Status::None,
                fire_paid: false
            }
        );
        assert_eq!(
            store.apply_status(id, Status::Paid, Some(10_000)),
            ApplyOutcome::Applied {
                old: Status::Pending,
                fire_paid: true
            }
        );
        // Webhook basi sesudah Paid tidak menggeser status.
        for stale in [
            Status::Pending,
            Status::Expired,
            Status::Cancelled,
            Status::Failed,
        ] {
            assert_eq!(store.apply_status(id, stale, None), ApplyOutcome::Ignored);
            assert_eq!(store.get(id).unwrap().status, Status::Paid);
        }
        // Paid -> Refunded sah, sesudah itu final.
        assert_eq!(
            store.apply_status(id, Status::Refunded, None),
            ApplyOutcome::Applied {
                old: Status::Paid,
                fire_paid: false
            }
        );
        assert_eq!(
            store.apply_status(id, Status::Paid, Some(10_000)),
            ApplyOutcome::Ignored
        );
        assert_eq!(store.get(id).unwrap().status, Status::Refunded);
    }

    #[test]
    fn expired_invoice_cannot_become_paid() {
        let mut inv = invoice(10_000);
        inv.status = Status::Pending;
        assert!(matches!(
            inv.apply_status(Status::Expired, None),
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(
            inv.apply_status(Status::Paid, Some(10_000)),
            ApplyOutcome::Ignored
        );
        assert!(!inv.paid_fired);
    }

    #[test]
    fn mark_paid_is_idempotent() {
        let mut inv = invoice(10_000);
        assert!(inv.mark_paid());
        assert!(!inv.mark_paid());
        assert!(!inv.mark_paid());
        assert!(inv.paid_fired);
    }

    #[test]
    fn paid_fires_exactly_once_through_apply_status() {
        let mut inv = invoice(10_000);
        inv.status = Status::Pending;
        assert_eq!(
            inv.apply_status(Status::Paid, Some(10_000)),
            ApplyOutcome::Applied {
                old: Status::Pending,
                fire_paid: true
            }
        );
        // Replay webhook Paid: diabaikan, tidak menyala lagi.
        assert_eq!(
            inv.apply_status(Status::Paid, Some(10_000)),
            ApplyOutcome::Ignored
        );
    }

    #[test]
    fn amount_binding_rejects_mismatch() {
        let mut inv = invoice(10_000);
        inv.status = Status::Pending;
        assert!(amount_matches(&inv, None));
        assert!(amount_matches(&inv, Some(10_000)));
        assert!(!amount_matches(&inv, Some(9_999)));
        assert_eq!(
            inv.apply_status(Status::Paid, Some(9_999)),
            ApplyOutcome::AmountMismatch
        );
        assert_eq!(inv.status, Status::Pending);
        assert!(!inv.paid_fired);
        // Tanpa jumlah laporan tetap boleh.
        assert!(matches!(
            inv.apply_status(Status::Paid, None),
            ApplyOutcome::Applied {
                fire_paid: true,
                ..
            }
        ));
    }

    #[test]
    fn currency_binding() {
        let inv = invoice(10_000);
        assert!(currency_matches(&inv, None));
        assert!(currency_matches(&inv, Some("")));
        assert!(currency_matches(&inv, Some("IDR")));
        assert!(!currency_matches(&inv, Some("USD")));
    }

    #[test]
    fn qris_amount_bounds() {
        assert!(validate_qris_amount(1_499).is_err());
        assert!(validate_qris_amount(1_500).is_ok());
        assert!(validate_qris_amount(10_000_000).is_ok());
        assert!(validate_qris_amount(10_000_001).is_err());
        assert!(validate_qris_amount(0).is_err());
        assert!(validate_qris_amount(-1_500).is_err());
    }

    #[test]
    fn payment_validation() {
        // PAY generik: > 0 + currency dikenal.
        assert!(validate_payment(1, "USD", 7).is_ok());
        assert!(validate_payment(0, "USD", 7).is_err());
        assert!(validate_payment(-100, "USD", 7).is_err());
        assert!(validate_payment(100, "KWD", 7).is_ok());
        assert!(validate_payment(100, "XXX", 7).is_err());
        assert!(validate_payment(100, "idr", 7).is_err());
        assert!(validate_payment(100, "ID", 7).is_err());
        assert!(validate_payment(100, "IDRX", 7).is_err());
        assert!(validate_payment(100, "", 7).is_err());
        // QRIS+IDR lewat API generik tetap kena batas QRIS.
        assert!(validate_payment(1_499, "IDR", METHOD_QRIS).is_err());
        assert!(validate_payment(1_500, "IDR", METHOD_QRIS).is_ok());
        assert!(validate_payment(10_000_001, "IDR", METHOD_QRIS).is_err());
        // Method lain IDR tidak kena batas QRIS.
        assert!(validate_payment(1_000, "IDR", 1).is_ok());
    }

    #[test]
    fn expiry_default_resolution() {
        assert_eq!(resolve_expiry_seconds(0, 900), 900);
        assert_eq!(resolve_expiry_seconds(0, 300), 300);
        assert_eq!(resolve_expiry_seconds(0, 0), DEFAULT_EXPIRY_SECONDS);
        assert_eq!(resolve_expiry_seconds(60, 900), 60);
    }

    #[test]
    fn order_id_format_and_uniqueness() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1_000 {
            let id = make_order_id(ORDER_PREFIX);
            assert!(id.starts_with("QRIS-"), "{id}");
            assert!(id.len() <= 50, "{id}");
            assert!(
                id.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "{id}"
            );
            // {prefix}{epoch_ms}-{counter}-{rand:08x}
            let rest = &id["QRIS-".len()..];
            let parts: Vec<&str> = rest.split('-').collect();
            assert_eq!(parts.len(), 3, "{id}");
            assert!(parts[0].bytes().all(|b| b.is_ascii_digit()), "{id}");
            assert!(parts[1].bytes().all(|b| b.is_ascii_digit()), "{id}");
            assert_eq!(parts[2].len(), 8, "{id}");
            assert!(parts[2].bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
            assert!(seen.insert(id));
        }
        // Prefix panjang tetap dipotong 50 char.
        assert_eq!(make_order_id(&"X".repeat(60)).len(), 50);
    }

    #[test]
    fn store_create_get_and_order_index() {
        let mut store = Store::new();
        assert!(store.is_empty());
        let a = store.create(invoice(10_000));
        let b = store.create(Invoice {
            order_id: "QRIS-custom-1".to_string(),
            created_at: 1_700_000_000,
            expires_at: 1_700_000_900,
            ..invoice(20_000)
        });
        assert_eq!((a, b), (1, 2));
        assert_eq!(store.len(), 2);

        let inv_a = store.get(a).unwrap();
        assert_eq!(inv_a.id, 1);
        assert!(!inv_a.order_id.is_empty());
        assert!(inv_a.created_at > 0);
        assert_eq!(inv_a.status, Status::None);

        let inv_b = store.by_order_id("QRIS-custom-1").unwrap();
        assert_eq!(inv_b.id, b);
        assert_eq!(inv_b.created_at, 1_700_000_000);
        assert_eq!(inv_b.expires_at, 1_700_000_900);

        store.get_mut(b).unwrap().provider_ref = "txn-1".to_string();
        assert_eq!(store.get(b).unwrap().provider_ref, "txn-1");
        store.by_order_id_mut("QRIS-custom-1").unwrap().qr_string = "000201".to_string();
        assert_eq!(store.get(b).unwrap().qr_string, "000201");

        assert!(store.get(999).is_none());
        assert!(store.get_mut(999).is_none());
        assert!(store.by_order_id("tidak-ada").is_none());
        assert_eq!(
            store.apply_status(999, Status::Pending, None),
            ApplyOutcome::UnknownInvoice
        );
    }

    #[test]
    fn store_regenerates_duplicate_order_id() {
        let mut store = Store::new();
        let a = store.create(Invoice {
            order_id: "QRIS-sama".to_string(),
            ..invoice(10_000)
        });
        let b = store.create(Invoice {
            order_id: "QRIS-sama".to_string(),
            ..invoice(10_000)
        });
        assert_ne!(
            store.get(a).unwrap().order_id,
            store.get(b).unwrap().order_id
        );
        assert_eq!(store.by_order_id("QRIS-sama").unwrap().id, a);
        let b_order = store.get(b).unwrap().order_id.clone();
        assert_eq!(store.by_order_id(&b_order).unwrap().id, b);
    }

    #[test]
    fn pending_lists_only_pending_sorted_by_id() {
        let mut store = Store::new();
        let a = store.create(invoice(10_000));
        let b = store.create(invoice(10_000));
        let c = store.create(invoice(10_000));
        store.apply_status(a, Status::Pending, None);
        store.apply_status(b, Status::Pending, None);
        store.apply_status(b, Status::Paid, Some(10_000));
        store.apply_status(c, Status::Pending, None);
        let ids: Vec<i32> = store.pending().iter().map(|inv| inv.id).collect();
        assert_eq!(ids, vec![a, c]);
    }

    #[test]
    fn minor_format_and_parse_match_original() {
        assert_eq!(format_minor(10_000, "IDR"), "10000");
        assert_eq!(format_minor(1_050, "USD"), "10.50");
        assert_eq!(format_minor(5, "USD"), "0.05");
        assert_eq!(format_minor(1_234, "KWD"), "1.234");
        assert_eq!(parse_minor("10.50", "USD"), Some(1_050));
        assert_eq!(parse_minor("10.505", "USD"), None);
        assert_eq!(parse_minor("10000", "IDR"), Some(10_000));
        assert_eq!(parse_minor("10000.50", "IDR"), None);
        assert_eq!(parse_minor("", "USD"), None);
        assert_eq!(parse_minor("abc", "USD"), None);
        assert_eq!(currency_exponent("XXX"), None);
        assert_eq!(currency_exponent("IDR"), Some(0));
    }
}
