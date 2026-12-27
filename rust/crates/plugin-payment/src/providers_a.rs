//! Provider slice A: Midtrans + Xendit, port dari samp-qris milik Farhan
//! (src/providers.cpp, src/midtrans_methods.cpp, src/xendit_methods.cpp).
//!
//! Midtrans: Core API klasik `POST /v2/charge` (QRIS, VA bca/bni/bri/
//! permata/cimb, Mandiri Bill/echannel, GoPay, ShopeePay, OVO, cstore,
//! Akulaku, Kredivo, credit_card token+3DS) + Snap hosted checkout
//! (`POST /snap/v1/transactions`) untuk HostedCheckout dan metode yang
//! tidak ada di Core API klasik (DANA, VA danamon/bsi/seabank/saqu/other).
//! Status/cancel/refund: `GET|POST /v2/{order_id}/status|cancel|refund`.
//!
//! Xendit: Payments API v3 `POST /v3/payment_requests`
//! (api-version 2024-11-11) untuk QRIS, VA, e-wallet, retail, card,
//! paylater, direct debit, bank transfer (=VA); hosted checkout lewat
//! Invoice API `POST /v2/invoices`.
//!
//! `Created.provider_ref`: Midtrans transaction_id (Snap: token);
//! Xendit payment_request_id (`pr-...`) atau invoice id (hosted).
//! `xendit_status`/`xendit_cancel` membedakan hosted dari prefix `pr-`.
//! Refund Xendit butuh payment id (`py-...`), bukan payment_request_id:
//! id itu dikembalikan lewat `StatusUpdate.provider_ref`
//! (latest_payment_id) dan diteruskan integrator ke `xendit_refund`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::{json, Map, Value};

use crate::types::{Config, CreateRequest, Created, Http, ProviderResult, Status, StatusUpdate};

// PAY_METHOD_* (payment.inc)
const M_QRIS: i32 = 0;
const M_VIRTUAL_ACCOUNT: i32 = 1;
const M_MANDIRI_BILL: i32 = 2;
const M_EWALLET: i32 = 3;
const M_RETAIL_OUTLET: i32 = 4;
const M_CARD: i32 = 5;
const M_PAYLATER: i32 = 6;
const M_HOSTED_CHECKOUT: i32 = 7;
// 8 = PAYPAL, 9 = CRYPTO (provider lain)
const M_DIRECT_DEBIT: i32 = 10;
const M_BANK_TRANSFER: i32 = 11;

// PAY_INSTR_* (payment.inc)
const I_NONE: i32 = 0;
const I_QR_STRING: i32 = 1;
const I_QR_URL: i32 = 2;
const I_VA_NUMBER: i32 = 3;
const I_PAYMENT_CODE: i32 = 4;
const I_REDIRECT_URL: i32 = 5;
const I_DEEPLINK: i32 = 6;
const I_BILL_KEY: i32 = 7;

// ---------- helper bersama ----------

fn trunc(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn json_str(j: &Value, key: &str) -> String {
    j.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// Basic auth persis asli: base64("<key>:") untuk kedua provider.
fn basic_auth_headers(key: &str) -> Vec<(String, String)> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{key}:"));
    vec![
        ("Authorization".into(), format!("Basic {encoded}")),
        ("Content-Type".into(), "application/json".into()),
        ("Accept".into(), "application/json".into()),
    ]
}

fn strip_trailing_slash(s: &str) -> String {
    let mut out = s.to_string();
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

/// cfg.mock_base (PAY_MOCK_BASE) menggantikan semua base URL provider.
fn base_url(cfg: &Config, real: &str) -> String {
    if cfg.mock_base.is_empty() {
        real.to_string()
    } else {
        strip_trailing_slash(&cfg.mock_base)
    }
}

/// Id unik refund (pengganti MakeOrderId("RF-") asli, maks 50 char).
fn make_refund_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let id = format!(
        "RF-{}-{}-{:08x}",
        now.as_millis(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
        (now.as_nanos() as u64) & 0xffff_ffff
    );
    trunc(&id, 50)
}

/// Epoch detik -> "YYYY-MM-DDTHH:MM:SSZ" (Iso8601Utc asli).
fn iso8601_utc(epoch_seconds: i64) -> String {
    let days = epoch_seconds.div_euclid(86_400);
    let secs = epoch_seconds.rem_euclid(86_400);
    // Algoritma civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Eksponen minor-unit ISO 4217 (CurrencyExponent asli); -1 = tak dikenal.
fn currency_exponent(cur: &str) -> i32 {
    match cur {
        "IDR" | "JPY" | "KRW" | "VND" | "CLP" => 0,
        "USD" | "EUR" | "GBP" | "SGD" | "MYR" | "AUD" | "PHP" | "THB" | "INR" | "BRL"
        | "MXN" | "CAD" | "NZD" | "HKD" | "TWD" | "CNY" | "PLN" | "SEK" | "NOK" | "DKK"
        | "CHF" | "ZAR" | "AED" | "SAR" | "TRY" | "RUB" | "UAH" | "CZK" | "HUF" => 2,
        "KWD" | "BHD" | "OMR" => 3,
        _ => -1,
    }
}

/// Minor units -> string desimal ("10000" IDR, "10.50" USD), FormatMinor asli.
fn format_minor(minor: i64, cur: &str) -> String {
    let exp = currency_exponent(cur).max(0) as usize;
    let neg = minor < 0;
    let mut digits = minor.unsigned_abs().to_string();
    if exp == 0 {
        return format!("{}{digits}", if neg { "-" } else { "" });
    }
    if digits.len() <= exp {
        digits = format!("{}{digits}", "0".repeat(exp + 1 - digits.len()));
    }
    let split = digits.len() - exp;
    format!(
        "{}{}.{}",
        if neg { "-" } else { "" },
        &digits[..split],
        &digits[split..]
    )
}

/// gross_amount Midtrans "10000.00" -> integer IDR (ParseGrossAmount asli).
fn parse_gross_amount(s: &str) -> Option<i64> {
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b == b'0')
    {
        return None;
    }
    whole.parse().ok()
}

/// Jumlah dari field JSON: angka (minor, diskala eksponen currency bila
/// desimal) atau string desimal. None = gateway tidak melaporkan.
fn json_amount(j: &Value, key: &str) -> Option<i64> {
    match j.get(key)? {
        Value::Number(n) => {
            if let Some(v) = n.as_i64() {
                Some(v)
            } else {
                let exp = currency_exponent(&json_str(j, "currency")).max(0);
                n.as_f64()
                    .map(|f| (f * 10f64.powi(exp)).round() as i64)
            }
        }
        Value::String(s) => parse_gross_amount(s),
        _ => None,
    }
}

// ---------- Midtrans ----------

fn midtrans_base(cfg: &Config) -> String {
    base_url(
        cfg,
        if cfg.midtrans_production {
            "https://api.midtrans.com"
        } else {
            "https://api.sandbox.midtrans.com"
        },
    )
}

fn midtrans_snap_base(cfg: &Config) -> String {
    base_url(
        cfg,
        if cfg.midtrans_production {
            "https://app.midtrans.com"
        } else {
            "https://app.sandbox.midtrans.com"
        },
    )
}

fn channel_lower(req: &CreateRequest) -> String {
    req.channel.trim().to_ascii_lowercase()
}

fn validate_midtrans(req: &CreateRequest) -> ProviderResult<()> {
    let cur = if req.currency.is_empty() {
        "IDR".to_string()
    } else {
        req.currency.to_ascii_uppercase()
    };
    if cur != "IDR" {
        return Err(format!("midtrans only supports IDR, got {cur}"));
    }
    if req.amount_minor <= 0 {
        return Err("midtrans amount must be a positive IDR integer".into());
    }
    if req.order_id.is_empty() {
        return Err("midtrans order_id is required".into());
    }
    Ok(())
}

/// transaction_details + customer_details + item_details (BaseBody asli;
/// item_details selalu dikirim — wajib Akulaku; customer_details bila ada
/// data payer — wajib Akulaku PayLater).
fn midtrans_base_body(req: &CreateRequest) -> Map<String, Value> {
    let mut body = Map::new();
    body.insert(
        "transaction_details".into(),
        json!({"order_id": req.order_id, "gross_amount": req.amount_minor}),
    );
    let name = if req.customer_name.is_empty() {
        &req.reference
    } else {
        &req.customer_name
    };
    let mut customer = Map::new();
    if !name.is_empty() {
        customer.insert("first_name".into(), json!(trunc(name, 255)));
    }
    if !req.customer_email.is_empty() {
        customer.insert("email".into(), json!(trunc(&req.customer_email, 255)));
    }
    if !req.customer_phone.is_empty() {
        customer.insert("phone".into(), json!(trunc(&req.customer_phone, 255)));
    }
    if !customer.is_empty() {
        body.insert("customer_details".into(), Value::Object(customer));
    }
    let mut item_name = if req.description.is_empty() {
        req.reference.clone()
    } else {
        req.description.clone()
    };
    if item_name.is_empty() {
        item_name = "Payment".into();
    }
    // Alfamart menolak '|' di item_details.
    item_name = item_name.replace('|', "-");
    body.insert(
        "item_details".into(),
        json!([{"id": "item-1", "price": req.amount_minor, "quantity": 1,
                "name": trunc(&item_name, 50)}]),
    );
    body
}

/// URL callback wallet: placeholder example.com tidak boleh menimpa
/// finish URL dashboard (ReturnUrl/CancelUrl asli; CreateRequest tidak
/// punya success_url per-invoice).
fn midtrans_return_url(cfg: &Config) -> String {
    if !cfg.checkout_success_url.is_empty() && !cfg.checkout_success_url.contains("example.com") {
        cfg.checkout_success_url.clone()
    } else {
        String::new()
    }
}

fn midtrans_cancel_url(cfg: &Config) -> String {
    if !cfg.checkout_cancel_url.is_empty() && !cfg.checkout_cancel_url.contains("example.com") {
        cfg.checkout_cancel_url.clone()
    } else {
        String::new()
    }
}

fn is_snap_only_va(ch: &str) -> bool {
    matches!(ch, "danamon" | "bsi" | "seabank" | "saqu" | "other" | "other_va")
}

fn snap_va_code(ch: &str) -> String {
    if ch == "other" || ch == "other_va" {
        "other_va".into()
    } else {
        format!("{ch}_va")
    }
}

fn pretty_bank(bank: &str) -> String {
    match bank.to_ascii_lowercase().as_str() {
        "bca" => "BCA",
        "bni" => "BNI",
        "bri" => "BRI",
        "cimb" => "CIMB Niaga",
        "permata" => "Permata",
        "danamon" => "Danamon",
        "bsi" => "BSI",
        "seabank" => "SeaBank",
        "saqu" => "Saqu",
        "mandiri" => "Mandiri",
        "other" => "Other Bank",
        _ => return bank.to_string(),
    }
    .to_string()
}

fn pretty_store(store: &str) -> String {
    match store.to_ascii_lowercase().as_str() {
        "indomaret" => "Indomaret",
        "alfamart" => "Alfamart",
        "alfamidi" => "Alfamidi",
        "dan+dan" | "dandan" | "dan-dan" => "DAN+DAN",
        _ => return store.to_string(),
    }
    .to_string()
}

fn pretty_payment_type(pt: &str) -> String {
    match pt {
        "akulaku" => "Akulaku",
        "kredivo" => "Kredivo",
        "credit_card" => "Credit Card",
        "gopay" => "GoPay",
        "shopeepay" => "ShopeePay",
        "ovo" => "OVO",
        "dana" => "DANA",
        "qris" => "QRIS",
        "echannel" => "Mandiri Bill Payment",
        _ => return pt.to_string(),
    }
    .to_string()
}

fn echannel_body(body: &mut Map<String, Value>, req: &CreateRequest) {
    body.insert("payment_type".into(), json!("echannel"));
    let mut info2 = if req.description.is_empty() {
        req.reference.clone()
    } else {
        req.description.clone()
    };
    if info2.is_empty() {
        info2 = "Online purchase".into();
    }
    body.insert(
        "echannel".into(),
        json!({"bill_info1": "Payment:", "bill_info2": trunc(&info2, 30)}),
    );
}

/// BuildMidtransChargeBody asli: body Core API /v2/charge.
fn build_midtrans_charge_body(cfg: &Config, req: &CreateRequest) -> ProviderResult<String> {
    validate_midtrans(req)?;
    let ch = channel_lower(req);
    let mut body = midtrans_base_body(req);
    let mut custom_expiry = true; // OVO/card mengabaikannya

    match req.method {
        M_QRIS => {
            let mut acquirer = if cfg.midtrans_acquirer.is_empty() {
                "gopay".to_string()
            } else {
                cfg.midtrans_acquirer.clone()
            };
            match ch.as_str() {
                "" | "qris" => {}
                "gopay" => acquirer = "gopay".into(),
                "airpay" | "airpay shopee" | "shopeepay" | "shopee" => {
                    acquirer = "airpay shopee".into()
                }
                _ => {
                    return Err(format!(
                        "midtrans qris acquirer must be gopay or airpay shopee, got {ch}"
                    ))
                }
            }
            body.insert("payment_type".into(), json!("qris"));
            body.insert("qris".into(), json!({"acquirer": acquirer}));
        }
        M_VIRTUAL_ACCOUNT | M_BANK_TRANSFER => {
            if ch == "mandiri" || ch == "echannel" {
                // Mandiri tidak punya VA polos di Core API klasik.
                echannel_body(&mut body, req);
            } else if matches!(ch.as_str(), "bca" | "bni" | "bri" | "permata" | "cimb") {
                body.insert("payment_type".into(), json!("bank_transfer"));
                body.insert("bank_transfer".into(), json!({"bank": ch}));
            } else if is_snap_only_va(&ch) {
                return Err(format!(
                    "midtrans VA {ch} is not available via classic Core API charge; \
                     use snap (enabled_payments={}) or the BI-SNAP Core API",
                    snap_va_code(&ch)
                ));
            } else {
                return Err(format!(
                    "midtrans VA channel must be bca/bni/bri/permata/cimb/mandiri/\
                     danamon/bsi/seabank/saqu/other, got '{ch}'"
                ));
            }
        }
        M_MANDIRI_BILL => {
            if !ch.is_empty() && ch != "mandiri" && ch != "echannel" {
                return Err(format!(
                    "midtrans Mandiri Bill channel must be mandiri, got {ch}"
                ));
            }
            echannel_body(&mut body, req);
        }
        M_EWALLET => {
            let callback = midtrans_return_url(cfg);
            match ch.as_str() {
                "gopay" => {
                    body.insert("payment_type".into(), json!("gopay"));
                    if !callback.is_empty() {
                        body.insert(
                            "gopay".into(),
                            json!({"enable_callback": true, "callback_url": callback}),
                        );
                    }
                }
                "shopeepay" | "shopee" => {
                    body.insert("payment_type".into(), json!("shopeepay"));
                    // Objek shopeepay wajib; callback_url di dalamnya opsional.
                    let mut obj = Map::new();
                    if !callback.is_empty() {
                        obj.insert("callback_url".into(), json!(callback));
                    }
                    body.insert("shopeepay".into(), Value::Object(obj));
                }
                "ovo" => {
                    if req.customer_phone.is_empty() {
                        return Err(
                            "midtrans ovo requires customer_phone (ovo.payer_phone_number)"
                                .into(),
                        );
                    }
                    body.insert("payment_type".into(), json!("ovo"));
                    body.insert(
                        "ovo".into(),
                        json!({"payer_phone_number": req.customer_phone}),
                    );
                    custom_expiry = false; // jendela tetap 65 detik
                }
                "dana" => {
                    return Err(
                        "midtrans dana is not available via classic Core API charge; \
                         use snap (enabled_payments=dana) or the BI-SNAP Core API"
                            .into(),
                    )
                }
                _ => {
                    return Err(format!(
                        "midtrans e-wallet channel must be gopay/shopeepay/ovo/dana, got '{ch}'"
                    ))
                }
            }
        }
        M_RETAIL_OUTLET => {
            let store = match ch.as_str() {
                "indomaret" => "indomaret",
                // Kode Alfamart berlaku di seluruh grup (Alfamidi, DAN+DAN).
                "alfamart" | "alfamidi" | "dan+dan" | "dandan" | "dan-dan" => "alfamart",
                _ => {
                    return Err(format!(
                        "midtrans retail channel must be indomaret/alfamart/alfamidi/dan+dan, \
                         got '{ch}'"
                    ))
                }
            };
            body.insert("payment_type".into(), json!("cstore"));
            let mut cstore = Map::new();
            cstore.insert("store".into(), json!(store));
            let message = if req.description.is_empty() {
                &req.reference
            } else {
                &req.description
            };
            if !message.is_empty() {
                cstore.insert("message".into(), json!(trunc(message, 20)));
            }
            body.insert("cstore".into(), Value::Object(cstore));
        }
        M_PAYLATER => {
            if ch != "akulaku" && ch != "kredivo" {
                return Err(format!(
                    "midtrans paylater channel must be akulaku/kredivo, got '{ch}'"
                ));
            }
            body.insert("payment_type".into(), json!(ch));
        }
        M_CARD => {
            if req.token_id.is_empty() {
                return Err(
                    "midtrans credit_card requires token_id from frontend card \
                     tokenization (never raw PAN)"
                        .into(),
                );
            }
            body.insert("payment_type".into(), json!("credit_card"));
            // authentication=true: 3DS, response membawa redirect_url.
            body.insert(
                "credit_card".into(),
                json!({"token_id": req.token_id, "authentication": true}),
            );
            custom_expiry = false;
        }
        M_HOSTED_CHECKOUT => {
            return Err(
                "midtrans hosted checkout is Snap, not Core API charge; use snap".into(),
            )
        }
        _ => {
            return Err(
                "midtrans does not support this payment method via Core API charge".into(),
            )
        }
    }

    if custom_expiry && req.expiry_seconds > 0 {
        let minutes = req.expiry_seconds.div_ceil(60);
        body.insert(
            "custom_expiry".into(),
            json!({"expiry_duration": minutes, "unit": "minute"}),
        );
    }
    Ok(Value::Object(body).to_string())
}

/// Kode enabled_payments Snap; alias ramah dipetakan, kode tak dikenal error.
fn snap_enabled_code(input: &str) -> Option<String> {
    const KNOWN: &[&str] = &[
        "credit_card", "echannel", "permata_va", "bca_va", "bni_va", "bri_va", "cimb_va",
        "danamon_va", "bsi_va", "seabank_va", "saqu_va", "other_va", "gopay", "ovo", "dana",
        "shopeepay", "other_qris", "alfamart", "indomaret", "akulaku", "kredivo",
        "bank_transfer", "cstore",
    ];
    if KNOWN.contains(&input) {
        return Some(input.to_string());
    }
    match input {
        "bca" | "bni" | "bri" | "cimb" | "permata" | "danamon" | "bsi" | "seabank"
        | "saqu" => Some(format!("{input}_va")),
        "mandiri" => Some("echannel".into()),
        "other" => Some("other_va".into()),
        "qris" => Some("other_qris".into()),
        "card" => Some("credit_card".into()),
        "alfamidi" | "dan+dan" | "dandan" | "dan-dan" => Some("alfamart".into()),
        _ => None,
    }
}

/// BuildMidtransSnapBody asli. `channel` = daftar kode koma; kosong =
/// semua tipe pembayaran aktif di akun merchant.
fn build_midtrans_snap_body(
    cfg: &Config,
    req: &CreateRequest,
    channel: &str,
) -> ProviderResult<String> {
    validate_midtrans(req)?;
    let mut body = midtrans_base_body(req);

    let mut enabled: Vec<String> = Vec::new();
    for token in channel.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let code = snap_enabled_code(token).ok_or_else(|| {
            format!("midtrans snap enabled_payments code not recognized: {token}")
        })?;
        if !enabled.contains(&code) {
            enabled.push(code);
        }
    }
    if !enabled.is_empty() {
        body.insert("enabled_payments".into(), json!(enabled));
    }
    let wants = |code: &str| enabled.is_empty() || enabled.iter().any(|c| c == code);

    let callback = midtrans_return_url(cfg);
    if !callback.is_empty() {
        if wants("gopay") {
            body.insert(
                "gopay".into(),
                json!({"enable_callback": true, "callback_url": callback}),
            );
        }
        if wants("shopeepay") {
            body.insert("shopeepay".into(), json!({"callback_url": callback}));
        }
        if wants("dana") {
            body.insert("dana".into(), json!({"callback_url": callback}));
        }
    }
    if wants("credit_card") {
        body.insert("credit_card".into(), json!({"secure": true}));
    }

    let mut callbacks = Map::new();
    if !callback.is_empty() {
        callbacks.insert("finish".into(), json!(trunc(&callback, 255)));
    }
    let cancel = midtrans_cancel_url(cfg);
    if !cancel.is_empty() {
        callbacks.insert("error".into(), json!(trunc(&cancel, 255)));
    }
    if !callbacks.is_empty() {
        body.insert("callbacks".into(), Value::Object(callbacks));
    }

    if req.expiry_seconds > 0 {
        // Snap expiry: minimum 5 menit, maksimum 7 hari.
        let minutes = req.expiry_seconds.div_ceil(60).clamp(5, 7 * 24 * 60);
        body.insert(
            "expiry".into(),
            json!({"duration": minutes, "unit": "minute"}),
        );
        body.insert(
            "page_expiry".into(),
            json!({"duration": minutes, "unit": "minute"}),
        );
    }
    Ok(Value::Object(body).to_string())
}

fn midtrans_error_message(j: &Value) -> String {
    let mut msg = json_str(j, "status_message");
    if msg.is_empty() {
        if let Some(arr) = j.get("error_messages").and_then(Value::as_array) {
            let parts: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
            msg = parts.join("; ");
        }
    }
    msg
}

/// ParseMidtransChargeGeneric asli.
fn parse_midtrans_charge(body: &str, req: &CreateRequest) -> ProviderResult<Created> {
    let j: Value =
        serde_json::from_str(body).map_err(|e| format!("midtrans parse: {e}"))?;
    let code = json_str(&j, "status_code");
    if code != "200" && code != "201" {
        let msg = midtrans_error_message(&j);
        return Err(if msg.is_empty() {
            format!(
                "midtrans status_code {}",
                if code.is_empty() { "?" } else { &code }
            )
        } else {
            msg
        });
    }
    let payment_type = json_str(&j, "payment_type");
    let txn_status = json_str(&j, "transaction_status");
    if matches!(txn_status.as_str(), "deny" | "failure" | "cancel" | "expire") {
        let msg = json_str(&j, "status_message");
        return Err(if msg.is_empty() {
            format!("midtrans transaction {txn_status}")
        } else {
            msg
        });
    }

    let mut r = Created {
        order_id: req.order_id.clone(),
        provider_ref: json_str(&j, "transaction_id"),
        qr_string: json_str(&j, "qr_string"),
        ..Default::default()
    };

    // actions[]: deeplink-redirect (GoPay/ShopeePay), generate-qr-code.
    let mut deeplink = String::new();
    if let Some(actions) = j.get("actions").and_then(Value::as_array) {
        for a in actions {
            match json_str(a, "name").as_str() {
                "deeplink-redirect" => deeplink = json_str(a, "url"),
                "generate-qr-code" | "generate-qr-code-v2" if r.qr_url.is_empty() => {
                    r.qr_url = json_str(a, "url");
                }
                _ => {}
            }
        }
    }

    let va = j
        .get("va_numbers")
        .and_then(Value::as_array)
        .and_then(|a| a.first());
    if let Some(va) = va {
        r.instruction_type = I_VA_NUMBER;
        r.instruction_value = json_str(va, "va_number");
        let bank = json_str(va, "bank");
        let fallback = channel_lower(req);
        r.instruction_label = pretty_bank(if bank.is_empty() { &fallback } else { &bank });
    } else if !json_str(&j, "permata_va_number").is_empty() {
        r.instruction_type = I_VA_NUMBER;
        r.instruction_value = json_str(&j, "permata_va_number");
        r.instruction_label = "Permata".into();
    } else if !json_str(&j, "bill_key").is_empty() {
        let biller = json_str(&j, "biller_code");
        r.instruction_type = I_BILL_KEY;
        r.instruction_value = if biller.is_empty() {
            json_str(&j, "bill_key")
        } else {
            format!("{biller}/{}", json_str(&j, "bill_key"))
        };
        r.instruction_label = "Mandiri Bill Payment".into();
    } else if !json_str(&j, "payment_code").is_empty() {
        r.instruction_type = I_PAYMENT_CODE;
        r.instruction_value = json_str(&j, "payment_code");
        let store = json_str(&j, "store");
        let fallback = channel_lower(req);
        r.instruction_label = pretty_store(if store.is_empty() { &fallback } else { &store });
    } else if !json_str(&j, "redirect_url").is_empty() {
        // Akulaku / Kredivo / credit-card 3DS.
        r.instruction_type = I_REDIRECT_URL;
        r.instruction_value = json_str(&j, "redirect_url");
        r.checkout_url = r.instruction_value.clone();
        r.instruction_label = pretty_payment_type(&payment_type);
    } else if !deeplink.is_empty()
        && (payment_type == "gopay" || payment_type == "shopeepay" || req.method == M_EWALLET)
    {
        r.instruction_type = I_DEEPLINK;
        r.instruction_value = deeplink;
        let fallback = channel_lower(req);
        r.instruction_label = pretty_payment_type(if payment_type.is_empty() {
            &fallback
        } else {
            &payment_type
        });
    } else if !r.qr_string.is_empty() {
        r.instruction_type = I_QR_STRING;
        r.instruction_value = r.qr_string.clone();
        r.instruction_label = "QRIS".into();
    } else if !r.qr_url.is_empty() {
        r.instruction_type = I_QR_URL;
        r.instruction_value = r.qr_url.clone();
        r.instruction_label = pretty_payment_type(if payment_type.is_empty() {
            "qris"
        } else {
            &payment_type
        });
    } else if !deeplink.is_empty() {
        r.instruction_type = I_DEEPLINK;
        r.instruction_value = deeplink;
        r.instruction_label = pretty_payment_type(&payment_type);
    }

    if r.instruction_type != I_NONE && !r.instruction_value.is_empty() {
        return Ok(r);
    }
    if payment_type == "ovo" || (req.method == M_EWALLET && channel_lower(req) == "ovo") {
        // OVO: persetujuan push di aplikasi OVO, tanpa kode/URL.
        r.instruction_type = I_NONE;
        r.instruction_value = json_str(&j, "payer_phone_number");
        if r.instruction_value.is_empty() {
            r.instruction_value = req.customer_phone.clone();
        }
        r.instruction_label = "OVO".into();
        if r.provider_ref.is_empty() {
            return Err("midtrans ovo charge missing transaction_id".into());
        }
        return Ok(r);
    }
    if payment_type == "credit_card" || req.method == M_CARD {
        // Kartu tanpa challenge: capture/settlement tanpa redirect.
        r.instruction_label = "Credit Card".into();
        if r.provider_ref.is_empty() {
            return Err("midtrans credit_card charge missing transaction_id".into());
        }
        return Ok(r);
    }
    Err("midtrans charge missing payment instruction".into())
}

/// ParseMidtransSnap asli. provider_ref = token Snap (bukan transaction_id;
/// polling/webhook berkunci order_id).
fn parse_midtrans_snap(body: &str, req: &CreateRequest) -> ProviderResult<Created> {
    let j: Value =
        serde_json::from_str(body).map_err(|e| format!("midtrans snap parse: {e}"))?;
    let redirect = json_str(&j, "redirect_url");
    let token = json_str(&j, "token");
    if redirect.is_empty() {
        let mut msg = midtrans_error_message(&j);
        if msg.is_empty() {
            msg = json_str(&j, "message");
        }
        return Err(if msg.is_empty() {
            "midtrans snap missing redirect_url".into()
        } else {
            msg
        });
    }
    Ok(Created {
        order_id: req.order_id.clone(),
        instruction_type: I_REDIRECT_URL,
        instruction_value: redirect.clone(),
        instruction_label: "Midtrans Snap".into(),
        checkout_url: redirect,
        provider_ref: token,
        ..Default::default()
    })
}

/// MidtransStatusFromString asli.
fn midtrans_status_from_str(s: &str) -> Status {
    match s {
        "pending" => Status::Pending,
        "settlement" | "capture" => Status::Paid,
        "expire" => Status::Expired,
        "cancel" => Status::Cancelled,
        "deny" | "failure" => Status::Failed,
        "refund" | "partial_refund" => Status::Refunded,
        _ => Status::None,
    }
}

/// ParseMidtransStatus asli (juga dipakai cancel/refund).
fn parse_midtrans_status(body: &str) -> ProviderResult<StatusUpdate> {
    let j: Value =
        serde_json::from_str(body).map_err(|e| format!("midtrans parse: {e}"))?;
    let code = json_str(&j, "status_code");
    if code != "200" && code != "201" {
        let msg = json_str(&j, "status_message");
        return Err(if msg.is_empty() {
            format!("midtrans status_code {code}")
        } else {
            msg
        });
    }
    let status = midtrans_status_from_str(&json_str(&j, "transaction_status"));
    if status == Status::None {
        return Err("unknown transaction_status".into());
    }
    Ok(StatusUpdate {
        status,
        paid_amount_minor: json_amount(&j, "gross_amount"),
        provider_ref: json_str(&j, "transaction_id"),
    })
}

pub fn midtrans_create(
    cfg: &Config,
    http: &dyn Http,
    req: &CreateRequest,
) -> ProviderResult<Created> {
    if cfg.midtrans_server_key.is_empty() {
        return Err("midtrans server key not configured".into());
    }
    let ch = channel_lower(req);

    // Routing Snap: hosted checkout + metode yang tidak ada di Core API
    // klasik (DANA, VA danamon/bsi/seabank/saqu/other).
    let snap_channel: Option<String> = if req.method == M_HOSTED_CHECKOUT {
        Some(ch.clone()) // daftar koma atau kosong (= semua)
    } else if req.method == M_EWALLET && ch == "dana" {
        Some("dana".into())
    } else if (req.method == M_VIRTUAL_ACCOUNT || req.method == M_BANK_TRANSFER)
        && is_snap_only_va(&ch)
    {
        Some(snap_va_code(&ch))
    } else {
        None
    };

    let headers = basic_auth_headers(&cfg.midtrans_server_key);
    if let Some(snap_channel) = snap_channel {
        let body = build_midtrans_snap_body(cfg, req, &snap_channel)?;
        let url = format!("{}/snap/v1/transactions", midtrans_snap_base(cfg));
        let (status, resp) = http.request("POST", &url, &headers, &body)?;
        return parse_midtrans_snap(&resp, req)
            .map_err(|e| if e.is_empty() { format!("midtrans snap HTTP {status}") } else { e });
    }

    let body = build_midtrans_charge_body(cfg, req)?;
    let url = format!("{}/v2/charge", midtrans_base(cfg));
    let (status, resp) = http.request("POST", &url, &headers, &body)?;
    parse_midtrans_charge(&resp, req)
        .map_err(|e| if e.is_empty() { format!("midtrans charge HTTP {status}") } else { e })
}

pub fn midtrans_status(
    cfg: &Config,
    http: &dyn Http,
    order_id: &str,
) -> ProviderResult<StatusUpdate> {
    let url = format!("{}/v2/{order_id}/status", midtrans_base(cfg));
    let headers = basic_auth_headers(&cfg.midtrans_server_key);
    let (_status, resp) = http.request("GET", &url, &headers, "")?;
    parse_midtrans_status(&resp)
}

pub fn midtrans_cancel(cfg: &Config, http: &dyn Http, order_id: &str) -> ProviderResult<()> {
    let url = format!("{}/v2/{order_id}/cancel", midtrans_base(cfg));
    let headers = basic_auth_headers(&cfg.midtrans_server_key);
    let (_status, resp) = http.request("POST", &url, &headers, "{}")?;
    parse_midtrans_status(&resp).map(|_| ())
}

pub fn midtrans_refund(
    cfg: &Config,
    http: &dyn Http,
    order_id: &str,
    amount_minor: i64,
    reason: &str,
) -> ProviderResult<()> {
    let body = json!({
        "refund_key": make_refund_id(),
        "amount": amount_minor,
        "reason": if reason.is_empty() { "refund" } else { reason },
    })
    .to_string();
    let url = format!("{}/v2/{order_id}/refund", midtrans_base(cfg));
    let headers = basic_auth_headers(&cfg.midtrans_server_key);
    let (_status, resp) = http.request("POST", &url, &headers, &body)?;
    parse_midtrans_status(&resp).map(|_| ())
}

// ---------- Xendit ----------

fn xendit_base(cfg: &Config) -> String {
    base_url(cfg, "https://api.xendit.co")
}

fn xendit_headers(cfg: &Config) -> Vec<(String, String)> {
    basic_auth_headers(&cfg.xendit_secret_key)
}

fn xendit_v3_headers(cfg: &Config) -> Vec<(String, String)> {
    let mut h = xendit_headers(cfg);
    h.push(("api-version".into(), "2024-11-11".into()));
    h
}

/// "bca", "BCA", "bca-va", "ID_DANA" -> kunci "BCA" / "DANA".
fn normalize_xendit_channel(input: &str) -> String {
    let mut s: String = input
        .chars()
        .map(|c| match c {
            ' ' | '-' | '.' => '_',
            _ => c.to_ascii_uppercase(),
        })
        .collect();
    while s.starts_with('_') {
        s.remove(0);
    }
    while s.ends_with('_') {
        s.pop();
    }
    if let Some(rest) = s.strip_prefix("ID_") {
        s = rest.to_string(); // prefix e-wallet legacy
    }
    s
}

/// ResolveChannel asli: method+channel -> (channel_code v3, label).
/// HostedCheckout tidak punya channel_code (Invoice API).
fn resolve_xendit_channel(req: &CreateRequest) -> ProviderResult<(String, String)> {
    let mut ch = normalize_xendit_channel(&req.channel);
    let strip_suffix = |ch: &mut String, suffix: &str| {
        if ch.len() > suffix.len() && ch.ends_with(suffix) {
            ch.truncate(ch.len() - suffix.len());
        }
    };
    let pair = |code: &str, label: &str| Ok((code.to_string(), label.to_string()));

    match req.method {
        M_QRIS => {
            if !ch.is_empty() && ch != "QRIS" && ch != "QR" {
                return Err(format!(
                    "xendit qris channel must be QRIS, got {}",
                    req.channel
                ));
            }
            pair("QRIS", "QRIS")
        }
        M_VIRTUAL_ACCOUNT | M_BANK_TRANSFER => {
            // Bank transfer Xendit == VA.
            strip_suffix(&mut ch, "_VIRTUAL_ACCOUNT");
            strip_suffix(&mut ch, "_VA");
            const VAS: &[(&str, &str, &str)] = &[
                ("BCA", "BCA_VIRTUAL_ACCOUNT", "BCA Virtual Account"),
                ("BNI", "BNI_VIRTUAL_ACCOUNT", "BNI Virtual Account"),
                ("BRI", "BRI_VIRTUAL_ACCOUNT", "BRI Virtual Account"),
                ("MANDIRI", "MANDIRI_VIRTUAL_ACCOUNT", "Mandiri Virtual Account"),
                ("PERMATA", "PERMATA_VIRTUAL_ACCOUNT", "Permata Virtual Account"),
                ("BSI", "BSI_VIRTUAL_ACCOUNT", "BSI Virtual Account"),
                ("BJB", "BJB_VIRTUAL_ACCOUNT", "BJB Virtual Account"),
                ("CIMB", "CIMB_VIRTUAL_ACCOUNT", "CIMB Niaga Virtual Account"),
                ("CIMB_NIAGA", "CIMB_VIRTUAL_ACCOUNT", "CIMB Niaga Virtual Account"),
                ("BSS", "BSS_VIRTUAL_ACCOUNT", "Bank Sahabat Sampoerna Virtual Account"),
                (
                    "SAHABAT_SAMPOERNA",
                    "BSS_VIRTUAL_ACCOUNT",
                    "Bank Sahabat Sampoerna Virtual Account",
                ),
                ("BNC", "BNC_VIRTUAL_ACCOUNT", "BNC Virtual Account"),
                ("MUAMALAT", "MUAMALAT_VIRTUAL_ACCOUNT", "Muamalat Virtual Account"),
                ("DBS", "DBS_VIRTUAL_ACCOUNT", "DBS Virtual Account"),
                ("INA", "INA_VIRTUAL_ACCOUNT", "INA Virtual Account"),
            ];
            for (key, code, label) in VAS {
                if ch == *key {
                    return pair(code, label);
                }
            }
            Err(format!(
                "unsupported xendit virtual account channel: {} (supported: BCA BNI BRI \
                 MANDIRI PERMATA BSI BJB CIMB SAHABAT_SAMPOERNA/BSS BNC MUAMALAT DBS INA; \
                 Xendit documents no Danamon VA)",
                req.channel
            ))
        }
        M_EWALLET => {
            match ch.as_str() {
                "SHOPEE_PAY" | "SHOPEE" => ch = "SHOPEEPAY".into(),
                "LINK_AJA" => ch = "LINKAJA".into(),
                "JENIUS_PAY" | "JENIUS" => ch = "JENIUSPAY".into(),
                "ASTRA_PAY" => ch = "ASTRAPAY".into(),
                _ => {}
            }
            const EWS: &[(&str, &str)] = &[
                ("OVO", "OVO"),
                ("DANA", "DANA"),
                ("LINKAJA", "LinkAja"),
                ("SHOPEEPAY", "ShopeePay"),
                ("ASTRAPAY", "AstraPay"),
                ("JENIUSPAY", "JeniusPay"),
                ("GOPAY", "GoPay"),
            ];
            for (code, label) in EWS {
                if ch == *code {
                    return pair(code, label);
                }
            }
            Err(format!(
                "unsupported xendit ewallet channel: {} (supported: OVO DANA LINKAJA \
                 SHOPEEPAY ASTRAPAY JENIUSPAY GOPAY)",
                req.channel
            ))
        }
        M_RETAIL_OUTLET => match ch.as_str() {
            "ALFAMART" => pair("ALFAMART", "Alfamart"),
            "INDOMARET" => pair("INDOMARET", "Indomaret"),
            _ => Err(format!(
                "unsupported xendit retail channel: {} (supported: ALFAMART INDOMARET)",
                req.channel
            )),
        },
        M_CARD => {
            if !ch.is_empty() && !matches!(ch.as_str(), "CARDS" | "CARD" | "CREDIT_CARD" | "DEBIT_CARD") {
                return Err(format!(
                    "xendit card channel must be CARDS, got {}",
                    req.channel
                ));
            }
            pair("CARDS", "Card")
        }
        M_PAYLATER => match ch.as_str() {
            "AKULAKU" => pair("AKULAKU", "Akulaku"),
            "KREDIVO" => pair("KREDIVO", "Kredivo"),
            _ => Err(format!(
                "unsupported xendit paylater channel: {} (supported: AKULAKU KREDIVO)",
                req.channel
            )),
        },
        M_DIRECT_DEBIT => {
            strip_suffix(&mut ch, "_DIRECT_DEBIT");
            if matches!(ch.as_str(), "BCA_ONEKLIK" | "BCA_KLIKPAY" | "ONEKLIK" | "KLIKPAY") {
                ch = "BCA".into();
            }
            match ch.as_str() {
                "BRI" => pair("BRI_DIRECT_DEBIT", "BRI Direct Debit"),
                "MANDIRI" => pair("MANDIRI_DIRECT_DEBIT", "Mandiri Direct Debit"),
                "BCA" => pair("BCA_DIRECT_DEBIT", "BCA Direct Debit"),
                _ => Err(format!(
                    "unsupported xendit direct debit channel: {} (supported: BRI MANDIRI \
                     BCA, each needs a linked payment_token_id)",
                    req.channel
                )),
            }
        }
        M_HOSTED_CHECKOUT => pair("", "Xendit Checkout"),
        M_MANDIRI_BILL => Err(
            "xendit has no Mandiri bill payment; use VirtualAccount channel MANDIRI".into(),
        ),
        _ => Err("method not supported by xendit".into()),
    }
}

fn xendit_label_for_code(code: &str) -> String {
    if code.is_empty() {
        return String::new();
    }
    for method in [
        M_VIRTUAL_ACCOUNT,
        M_EWALLET,
        M_RETAIL_OUTLET,
        M_CARD,
        M_PAYLATER,
        M_DIRECT_DEBIT,
        M_QRIS,
    ] {
        let probe = CreateRequest {
            player_id: 0,
            amount_minor: 0,
            currency: String::new(),
            provider: crate::types::Provider::Xendit,
            method,
            channel: code.to_string(),
            reference: String::new(),
            description: String::new(),
            expiry_seconds: 0,
            customer_name: String::new(),
            customer_email: String::new(),
            customer_phone: String::new(),
            token_id: String::new(),
            order_id: String::new(),
        };
        if let Ok((resolved, label)) = resolve_xendit_channel(&probe) {
            if resolved == code {
                return label;
            }
        }
    }
    code.to_string()
}

/// Jumlah Xendit: integer untuk mata uang eksponen-0 (IDR), angka desimal
/// selain itu — dibangun via parse agar tanpa pembulatan float.
fn xendit_amount_json(req: &CreateRequest, currency: &str) -> Value {
    if currency_exponent(currency) == 0 {
        json!(req.amount_minor)
    } else {
        serde_json::from_str(&format_minor(req.amount_minor, currency))
            .unwrap_or_else(|_| json!(req.amount_minor))
    }
}

fn xendit_add_customer(body: &mut Map<String, Value>, req: &CreateRequest) {
    if req.customer_name.is_empty() && req.customer_email.is_empty() && req.customer_phone.is_empty()
    {
        return;
    }
    let mut customer = Map::new();
    customer.insert("reference_id".into(), json!(req.order_id));
    customer.insert("type".into(), json!("INDIVIDUAL"));
    if !req.customer_name.is_empty() {
        customer.insert(
            "individual_detail".into(),
            json!({"given_names": req.customer_name}),
        );
    }
    if !req.customer_email.is_empty() {
        customer.insert("email".into(), json!(req.customer_email));
    }
    if !req.customer_phone.is_empty() {
        customer.insert("mobile_number".into(), json!(req.customer_phone));
    }
    body.insert("customer".into(), Value::Object(customer));
}

fn xendit_add_return_urls(props: &mut Map<String, Value>, cfg: &Config) {
    props.insert(
        "success_return_url".into(),
        json!(cfg.checkout_success_url),
    );
    props.insert(
        "failure_return_url".into(),
        json!(cfg.checkout_cancel_url),
    );
}

fn customer_name_or<'a>(req: &'a CreateRequest, fallback: &'a str) -> &'a str {
    if !req.customer_name.is_empty() {
        &req.customer_name
    } else if !req.reference.is_empty() {
        &req.reference
    } else {
        fallback
    }
}

/// ErrorFromBody Xendit asli: "error_code: message".
fn xendit_error_from_body(body: &str, http_status: u16) -> String {
    if let Ok(j) = serde_json::from_str::<Value>(body) {
        let mut msg = json_str(&j, "message");
        let mut code = json_str(&j, "error_code");
        if msg.is_empty() {
            if let Some(first) = j
                .get("errors")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            {
                msg = json_str(first, "message");
                if code.is_empty() {
                    code = json_str(first, "code");
                }
            }
        }
        if !msg.is_empty() {
            return if code.is_empty() {
                msg
            } else {
                format!("{code}: {msg}")
            };
        }
        if !code.is_empty() {
            return code;
        }
    }
    format!("xendit HTTP {http_status}")
}

/// BuildXenditBody asli.
fn build_xendit_body(cfg: &Config, req: &CreateRequest) -> ProviderResult<String> {
    if req.order_id.is_empty() {
        return Err("xendit: order_id required".into());
    }
    if req.amount_minor <= 0 {
        return Err("xendit: amount must be > 0".into());
    }
    let currency = if req.currency.is_empty() {
        "IDR".to_string()
    } else {
        req.currency.clone()
    };
    if currency_exponent(&currency) < 0 {
        return Err(format!("xendit: unknown currency {currency}"));
    }
    let (channel_code, _label) = resolve_xendit_channel(req)?;

    // Channel ID hanya IDR; CARDS + hosted invoice menerima mata uang lain.
    let idr_only = req.method != M_CARD && req.method != M_HOSTED_CHECKOUT;
    if idr_only && currency != "IDR" {
        return Err(format!(
            "xendit channel {channel_code} is IDR-only, got {currency}"
        ));
    }

    let expires_epoch = if req.expiry_seconds > 0 {
        now_epoch() + req.expiry_seconds as i64
    } else {
        0
    };

    // ---- Hosted checkout: Invoice API (semua metode aktif) ----
    if req.method == M_HOSTED_CHECKOUT {
        let mut body = Map::new();
        body.insert("external_id".into(), json!(req.order_id));
        body.insert("amount".into(), xendit_amount_json(req, &currency));
        body.insert("currency".into(), json!(currency));
        if !req.description.is_empty() {
            body.insert("description".into(), json!(req.description));
        }
        if !req.customer_email.is_empty() {
            body.insert("payer_email".into(), json!(req.customer_email));
        }
        if !req.customer_name.is_empty()
            || !req.customer_email.is_empty()
            || !req.customer_phone.is_empty()
        {
            let mut customer = Map::new();
            if !req.customer_name.is_empty() {
                customer.insert("given_names".into(), json!(req.customer_name));
            }
            if !req.customer_email.is_empty() {
                customer.insert("email".into(), json!(req.customer_email));
            }
            if !req.customer_phone.is_empty() {
                customer.insert("mobile_number".into(), json!(req.customer_phone));
            }
            body.insert("customer".into(), Value::Object(customer));
        }
        body.insert(
            "success_redirect_url".into(),
            json!(cfg.checkout_success_url),
        );
        body.insert(
            "failure_redirect_url".into(),
            json!(cfg.checkout_cancel_url),
        );
        if req.expiry_seconds > 0 {
            body.insert("invoice_duration".into(), json!(req.expiry_seconds));
        }
        body.insert("should_send_email".into(), json!(false));
        return Ok(Value::Object(body).to_string());
    }

    // ---- Payments API v3 ----
    let mut body = Map::new();
    body.insert("reference_id".into(), json!(req.order_id));
    // Kode retail = REUSABLE_PAYMENT_CODE walau jumlah tetap (dok migrasi);
    // sisanya PAY sekali.
    body.insert(
        "type".into(),
        json!(if req.method == M_RETAIL_OUTLET {
            "REUSABLE_PAYMENT_CODE"
        } else {
            "PAY"
        }),
    );
    body.insert("country".into(), json!("ID"));
    body.insert("currency".into(), json!(currency));
    body.insert("request_amount".into(), xendit_amount_json(req, &currency));
    body.insert("capture_method".into(), json!("AUTOMATIC"));
    body.insert("channel_code".into(), json!(channel_code));
    if !req.description.is_empty() {
        body.insert("description".into(), json!(req.description));
    }
    if !req.reference.is_empty() {
        body.insert("metadata".into(), json!({"reference": req.reference}));
    }

    let mut props = Map::new();
    match req.method {
        M_QRIS => {
            if expires_epoch > 0 {
                props.insert("expires_at".into(), json!(iso8601_utc(expires_epoch)));
            }
        }
        M_VIRTUAL_ACCOUNT | M_BANK_TRANSFER => {
            // Field v3 = display_name; customer_name nama v2, masih diterima.
            let name = customer_name_or(req, "Customer");
            props.insert("display_name".into(), json!(name));
            props.insert("customer_name".into(), json!(name));
            if expires_epoch > 0 {
                props.insert("expires_at".into(), json!(iso8601_utc(expires_epoch)));
            }
        }
        M_EWALLET => {
            xendit_add_return_urls(&mut props, cfg);
            props.insert(
                "cancel_return_url".into(),
                json!(cfg.checkout_cancel_url),
            );
            if !req.customer_phone.is_empty() {
                props.insert("mobile_number".into(), json!(req.customer_phone));
            }
            if channel_code == "OVO" && req.customer_phone.is_empty() {
                return Err(
                    "xendit OVO requires customer_phone (mobile_number, E.164 e.g. \
                     +62812...)"
                        .into(),
                );
            }
            // JeniusPay mengenali payer dari $cashtag; token_id membawanya.
            if channel_code == "JENIUSPAY" && !req.token_id.is_empty() {
                props.insert("cashtag".into(), json!(req.token_id));
            }
            xendit_add_customer(&mut body, req);
        }
        M_RETAIL_OUTLET => {
            props.insert(
                "customer_name".into(),
                json!(customer_name_or(req, "Customer")),
            );
            if expires_epoch > 0 {
                props.insert("expires_at".into(), json!(iso8601_utc(expires_epoch)));
            }
        }
        M_CARD => {
            if req.token_id.is_empty() {
                return Err(
                    "xendit CARDS requires token_id (payment_token_id from the frontend; \
                     PAN is never accepted)"
                        .into(),
                );
            }
            body.insert("payment_token_id".into(), json!(req.token_id));
            xendit_add_return_urls(&mut props, cfg);
            xendit_add_customer(&mut body, req);
        }
        M_PAYLATER => {
            xendit_add_return_urls(&mut props, cfg);
            props.insert(
                "cancel_return_url".into(),
                json!(cfg.checkout_cancel_url),
            );
            if !req.customer_phone.is_empty() {
                props.insert("mobile_number".into(), json!(req.customer_phone));
            }
            xendit_add_customer(&mut body, req);
        }
        M_DIRECT_DEBIT => {
            if req.token_id.is_empty() {
                return Err(
                    "xendit direct debit requires token_id (payment_token_id from account \
                     linking via POST /v3/payment_tokens)"
                        .into(),
                );
            }
            body.insert("payment_token_id".into(), json!(req.token_id));
            xendit_add_return_urls(&mut props, cfg);
            if !req.customer_phone.is_empty() {
                props.insert(
                    "account_mobile_number".into(),
                    json!(req.customer_phone),
                );
                props.insert("mobile_number".into(), json!(req.customer_phone));
            }
            if !req.customer_email.is_empty() {
                props.insert("email".into(), json!(req.customer_email));
            }
            xendit_add_customer(&mut body, req);
        }
        _ => {}
    }
    if !props.is_empty() {
        body.insert("channel_properties".into(), Value::Object(props));
    }
    Ok(Value::Object(body).to_string())
}

/// ParseXenditCreateGeneric asli.
fn parse_xendit_create(body: &str, req: &CreateRequest) -> ProviderResult<Created> {
    let mut r = Created {
        order_id: req.order_id.clone(),
        ..Default::default()
    };
    if let Ok((_code, label)) = resolve_xendit_channel(req) {
        r.instruction_label = label;
    }
    let j: Value = serde_json::from_str(body).map_err(|e| format!("xendit parse: {e}"))?;
    if j.get("error_code").is_some() || j.get("errors").is_some() {
        return Err(xendit_error_from_body(body, 0));
    }

    let status = json_str(&j, "status");
    let channel_code = json_str(&j, "channel_code");
    if !channel_code.is_empty() {
        r.instruction_label = xendit_label_for_code(&channel_code);
    }

    // Response hosted invoice.
    let invoice_url = json_str(&j, "invoice_url");
    if !invoice_url.is_empty() || req.method == M_HOSTED_CHECKOUT {
        r.provider_ref = json_str(&j, "id");
        r.checkout_url = invoice_url.clone();
        r.instruction_type = I_REDIRECT_URL;
        r.instruction_value = invoice_url;
        if r.instruction_label.is_empty() {
            r.instruction_label = "Xendit Checkout".into();
        }
        if r.provider_ref.is_empty() || r.checkout_url.is_empty() || status == "EXPIRED" {
            return Err("xendit invoice create missing id/invoice_url".into());
        }
        return Ok(r);
    }

    r.provider_ref = json_str(&j, "payment_request_id");
    if r.provider_ref.is_empty() {
        r.provider_ref = json_str(&j, "id");
    }

    fn set_instruction(r: &mut Created, ty: i32, value: String) {
        if value.is_empty() || r.instruction_type != I_NONE {
            return;
        }
        r.instruction_type = ty;
        r.instruction_value = value;
    }
    // channel_properties yang di-echo response (nomor VA / kode retail /
    // QR string tinggal di sini pada sebagian bentuk).
    fn scan_props(r: &mut Created, p: &Value) {
        if !p.is_object() {
            return;
        }
        set_instruction(r, I_VA_NUMBER, json_str(p, "virtual_account_number"));
        set_instruction(r, I_VA_NUMBER, json_str(p, "account_number"));
        set_instruction(r, I_PAYMENT_CODE, json_str(p, "payment_code"));
        let mut qr = json_str(p, "qr_string");
        if qr.is_empty() {
            qr = json_str(p, "qr_checkout_string");
        }
        if !qr.is_empty() && r.qr_string.is_empty() {
            r.qr_string = qr;
        }
    }
    if let Some(props) = j.get("channel_properties") {
        scan_props(&mut r, props);
    }
    // Nesting payment_method legacy (bentuk v2), defensif.
    if let Some(pm) = j.get("payment_method").filter(|v| v.is_object()) {
        for key in [
            "virtual_account",
            "ewallet",
            "over_the_counter",
            "qr_code",
            "card",
            "direct_debit",
            "paylater",
        ] {
            if let Some(props) = pm.get(key).and_then(|v| v.get("channel_properties")) {
                scan_props(&mut r, props);
            }
        }
        if let Some(props) = pm.get("channel_properties") {
            scan_props(&mut r, props);
        }
        if r.qr_string.is_empty() {
            if let Some(qris) = pm.get("qris").filter(|v| v.is_object()) {
                r.qr_string = json_str(qris, "qr_string");
            }
            if r.qr_string.is_empty() {
                r.qr_string = json_str(pm, "qr_string");
            }
        }
    }

    // Field instruksi top-level.
    set_instruction(&mut r, I_VA_NUMBER, json_str(&j, "virtual_account_number"));
    set_instruction(&mut r, I_VA_NUMBER, json_str(&j, "account_number"));
    set_instruction(&mut r, I_PAYMENT_CODE, json_str(&j, "payment_code"));
    if r.qr_string.is_empty() {
        r.qr_string = json_str(&j, "qr_string");
    }
    if r.qr_string.is_empty() {
        r.qr_string = json_str(&j, "qr_checkout_string");
    }

    // actions[]: v3 {type, descriptor, value}; aksi e-wallet legacy
    // berbentuk objek *_checkout_url.
    let mut web_url = String::new();
    let mut deeplink_url = String::new();
    match j.get("actions") {
        Some(Value::Array(actions)) => {
            for a in actions {
                let descriptor = json_str(a, "descriptor");
                let ty = json_str(a, "type");
                let action = json_str(a, "action");
                let mut value = json_str(a, "value");
                if value.is_empty() {
                    value = json_str(a, "url");
                }
                if r.qr_string.is_empty() {
                    r.qr_string = json_str(a, "qr_checkout_string");
                }
                if value.is_empty() {
                    continue;
                }
                if (descriptor == "QR_STRING" || action == "QR_STRING")
                    && r.qr_string.is_empty()
                {
                    r.qr_string = value;
                } else if descriptor == "VIRTUAL_ACCOUNT_NUMBER" {
                    set_instruction(&mut r, I_VA_NUMBER, value);
                } else if descriptor == "PAYMENT_CODE" {
                    set_instruction(&mut r, I_PAYMENT_CODE, value);
                } else if descriptor == "DEEPLINK_URL" || action == "DEEPLINK" {
                    if deeplink_url.is_empty() {
                        deeplink_url = value;
                    }
                } else if descriptor == "WEB_URL"
                    || action == "WEB_URL"
                    || ty == "REDIRECT_CUSTOMER"
                {
                    if web_url.is_empty() {
                        web_url = value;
                    }
                } else if ty == "PRESENT_TO_CUSTOMER" {
                    // Descriptor tak dikenal: klasifikasikan dari method.
                    match req.method {
                        M_VIRTUAL_ACCOUNT | M_BANK_TRANSFER => {
                            set_instruction(&mut r, I_VA_NUMBER, value)
                        }
                        M_RETAIL_OUTLET => set_instruction(&mut r, I_PAYMENT_CODE, value),
                        M_QRIS if r.qr_string.is_empty() => r.qr_string = value,
                        _ => {}
                    }
                }
                // VALIDATE_OTP / RESEND_OTP / CAPTURE_PAYMENT: tanpa
                // instruksi pemain; status/webhook yang menggerakkan.
            }
        }
        Some(Value::Object(a)) => {
            web_url = json_str(&Value::Object(a.clone()), "mobile_web_checkout_url");
            if web_url.is_empty() {
                web_url = json_str(&Value::Object(a.clone()), "desktop_web_checkout_url");
            }
            deeplink_url = json_str(&Value::Object(a.clone()), "mobile_deeplink_checkout_url");
            if r.qr_string.is_empty() {
                r.qr_string = json_str(&Value::Object(a.clone()), "qr_checkout_string");
            }
        }
        _ => {}
    }

    if !r.qr_string.is_empty() {
        r.instruction_type = I_QR_STRING;
        r.instruction_value = r.qr_string.clone();
    }
    if !web_url.is_empty() {
        r.checkout_url = web_url.clone();
        if req.method == M_QRIS && r.qr_url.is_empty() {
            r.qr_url = web_url.clone();
        }
        set_instruction(&mut r, I_REDIRECT_URL, web_url);
    }
    if !deeplink_url.is_empty() {
        if r.checkout_url.is_empty() {
            r.checkout_url = deeplink_url.clone();
        }
        set_instruction(&mut r, I_DEEPLINK, deeplink_url);
    }

    let terminal_bad = matches!(
        status.as_str(),
        "FAILED" | "EXPIRED" | "CANCELLED" | "CANCELED" | "VOIDED"
    );
    // VA/retail/QRIS/paylater tak berguna tanpa instruksi. EWallet (push
    // OVO), Card, DirectDebit boleh selesai tanpa aksi.
    let needs_instruction = matches!(
        req.method,
        M_VIRTUAL_ACCOUNT | M_BANK_TRANSFER | M_RETAIL_OUTLET | M_QRIS | M_PAYLATER
    );
    if terminal_bad {
        return Err(format!("xendit payment request status {status}"));
    }
    if r.provider_ref.is_empty() {
        return Err("xendit create missing payment_request_id".into());
    }
    if needs_instruction && r.instruction_type == I_NONE {
        return Err("xendit create missing payment instruction".into());
    }
    Ok(r)
}

/// XenditStatusFromString asli + ACCEPTING_PAYMENTS (status retail
/// REUSABLE_PAYMENT_CODE di fixture) + REFUNDED.
fn xendit_status_from_str(s: &str) -> Status {
    match s {
        "PENDING" | "REQUIRES_ACTION" | "ACTIVE" | "AWAITING_CAPTURE"
        | "ACCEPTING_PAYMENTS" => Status::Pending,
        "SUCCEEDED" | "COMPLETED" | "PAID" | "SETTLED" => Status::Paid,
        "EXPIRED" => Status::Expired,
        "CANCELLED" | "CANCELED" => Status::Cancelled,
        "FAILED" | "VOIDED" => Status::Failed,
        "REFUNDED" => Status::Refunded,
        _ => Status::None,
    }
}

/// ParseXenditStatus asli; provider_ref diisi latest_payment_id (py-...,
/// handle refund) bila ada, selain itu ref yang diminta.
fn parse_xendit_status(body: &str, requested_ref: &str) -> ProviderResult<StatusUpdate> {
    let j: Value = serde_json::from_str(body).map_err(|e| format!("xendit parse: {e}"))?;
    if j.get("error_code").is_some() {
        return Err(xendit_error_from_body(body, 0));
    }
    let status = xendit_status_from_str(&json_str(&j, "status"));
    if status == Status::None {
        return Err("unknown xendit status".into());
    }
    let paid = json_amount(&j, "request_amount").or_else(|| json_amount(&j, "amount"));
    let payment_id = json_str(&j, "latest_payment_id");
    Ok(StatusUpdate {
        status,
        paid_amount_minor: paid,
        provider_ref: if payment_id.is_empty() {
            requested_ref.to_string()
        } else {
            payment_id
        },
    })
}

pub fn xendit_create(
    cfg: &Config,
    http: &dyn Http,
    req: &CreateRequest,
) -> ProviderResult<Created> {
    let body = build_xendit_body(cfg, req)?;
    let mut headers = xendit_headers(cfg);
    headers.push(("Idempotency-key".into(), req.order_id.clone()));
    let url = if req.method == M_HOSTED_CHECKOUT {
        // Invoice API: tanpa header api-version (itu Payments API v3).
        format!("{}/v2/invoices", xendit_base(cfg))
    } else {
        headers.push(("api-version".into(), "2024-11-11".into()));
        format!("{}/v3/payment_requests", xendit_base(cfg))
    };
    let (status, resp) = http.request("POST", &url, &headers, &body)?;
    match parse_xendit_create(&resp, req) {
        Ok(created) if (200..300).contains(&status) => Ok(created),
        Ok(_) => Err(xendit_error_from_body(&resp, status)),
        Err(e) => Err(e),
    }
}

/// `provider_ref` = payment_request_id (`pr-...`) atau invoice id hosted.
pub fn xendit_status(
    cfg: &Config,
    http: &dyn Http,
    provider_ref: &str,
) -> ProviderResult<StatusUpdate> {
    let (url, headers) = if provider_ref.starts_with("pr-") {
        (
            format!("{}/v3/payment_requests/{provider_ref}", xendit_base(cfg)),
            xendit_v3_headers(cfg),
        )
    } else {
        (
            format!("{}/v2/invoices/{provider_ref}", xendit_base(cfg)),
            xendit_headers(cfg),
        )
    };
    let (_status, resp) = http.request("GET", &url, &headers, "")?;
    parse_xendit_status(&resp, provider_ref)
}

/// Cancel payment request, atau expire hosted invoice.
pub fn xendit_cancel(cfg: &Config, http: &dyn Http, provider_ref: &str) -> ProviderResult<()> {
    let (url, headers) = if provider_ref.starts_with("pr-") {
        (
            format!(
                "{}/v3/payment_requests/{provider_ref}/cancel",
                xendit_base(cfg)
            ),
            xendit_v3_headers(cfg),
        )
    } else {
        (
            format!("{}/v2/invoices/{provider_ref}/expire", xendit_base(cfg)),
            xendit_headers(cfg),
        )
    };
    let (status, resp) = http.request("POST", &url, &headers, "{}")?;
    if !(200..300).contains(&status) || resp.contains("\"error_code\"") {
        return Err(xendit_error_from_body(&resp, status));
    }
    Ok(())
}

/// `provider_ref` di sini = payment id `py-...` (dari
/// StatusUpdate.provider_ref), bukan payment_request_id.
pub fn xendit_refund(
    cfg: &Config,
    http: &dyn Http,
    provider_ref: &str,
    amount_minor: i64,
    reason: &str,
) -> ProviderResult<()> {
    let body = json!({
        "reference_id": make_refund_id(),
        "payment_id": provider_ref,
        "amount": amount_minor,
        "reason": if reason.is_empty() { "REQUESTED_BY_CUSTOMER" } else { reason },
    })
    .to_string();
    let mut headers = xendit_v3_headers(cfg);
    headers.push(("Idempotency-key".into(), make_refund_id()));
    let url = format!("{}/v3/refunds", xendit_base(cfg));
    let (status, resp) = http.request("POST", &url, &headers, &body)?;
    if !(200..300).contains(&status) || resp.contains("\"error_code\"") {
        return Err(xendit_error_from_body(&resp, status));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Provider;
    use std::sync::Mutex;
    use std::collections::VecDeque;

    #[derive(Debug, Clone)]
    struct Call {
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    struct MockHttp {
        responses: Mutex<VecDeque<(u16, String)>>,
        calls: Mutex<Vec<Call>>,
    }

    impl MockHttp {
        fn new(responses: Vec<(u16, &str)>) -> Self {
            Self {
                responses: Mutex::new(
                    responses
                        .into_iter()
                        .map(|(s, b)| (s, b.to_string()))
                        .collect(),
                ),
                calls: Mutex::new(Vec::new()),
            }
        }
        fn call(&self, i: usize) -> Call {
            self.calls.lock().unwrap()[i].clone()
        }
        fn n_calls(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
    }

    impl Http for MockHttp {
        fn request(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            body: &str,
        ) -> Result<(u16, String), String> {
            self.calls.lock().unwrap().push(Call {
                method: method.into(),
                url: url.into(),
                headers: headers.to_vec(),
                body: body.into(),
            });
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| "mock: no queued response".to_string())
        }
    }

    fn header<'a>(call: &'a Call, name: &str) -> Option<&'a str> {
        call.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn body_json(call: &Call) -> Value {
        serde_json::from_str(&call.body).expect("request body is JSON")
    }

    fn cfg_midtrans() -> Config {
        Config {
            midtrans_server_key: "SB-Mid-server-TEST".into(),
            midtrans_acquirer: "gopay".into(),
            checkout_success_url: "https://example.com/payment/success".into(),
            checkout_cancel_url: "https://example.com/payment/cancel".into(),
            ..Default::default()
        }
    }

    fn cfg_xendit() -> Config {
        Config {
            xendit_secret_key: "xnd_development_TEST".into(),
            checkout_success_url: "https://example.com/payment/success".into(),
            checkout_cancel_url: "https://example.com/payment/cancel".into(),
            ..Default::default()
        }
    }

    fn req(provider: Provider, method: i32, channel: &str) -> CreateRequest {
        CreateRequest {
            player_id: 0,
            amount_minor: 44_000,
            currency: "IDR".into(),
            provider,
            method,
            channel: channel.into(),
            reference: "Ahmad".into(),
            description: "Donasi server".into(),
            expiry_seconds: 900,
            customer_name: "Ahmad Gunawan".into(),
            customer_email: "ahmad@example.com".into(),
            customer_phone: "+6281234567890".into(),
            token_id: String::new(),
            order_id: "PAY-TEST-0001".into(),
        }
    }

    // ---- fixture samp-qris (nilai penting disalin) ----
    const MT_QRIS_OK: &str = r#"{"status_code":"201","status_message":"QRIS transaction is created","transaction_id":"0d8178e1-c6c7-4ab4-81a6-893be9d924ab","order_id":"QRIS-TEST-0001","gross_amount":"10000.00","currency":"IDR","payment_type":"qris","transaction_status":"pending","acquirer":"gopay","actions":[{"name":"generate-qr-code","method":"GET","url":"https://api.sandbox.midtrans.com/v2/qris/0d8178e1-c6c7-4ab4-81a6-893be9d924ab/qr-code"}],"qr_string":"00020101021226620014COM.GO-JEK.WWW"}"#;
    const MT_VA_BCA_OK: &str = r#"{"status_code":"201","transaction_id":"be03df7d-2f97-4c8c-a53c-8959f1b67295","order_id":"PAY-TEST-VA-BCA","gross_amount":"44000.00","payment_type":"bank_transfer","transaction_status":"pending","va_numbers":[{"bank":"bca","va_number":"812785002530231"}]}"#;
    const MT_VA_PERMATA_OK: &str = r#"{"status_code":"201","transaction_id":"035ca76c-b814-4264-9e63-68142351df83","payment_type":"bank_transfer","transaction_status":"pending","permata_va_number":"850003072869607"}"#;
    const MT_ECHANNEL_OK: &str = r#"{"status_code":"201","transaction_id":"abb2d93f-dae3-4183-936d-4145423ad72f","payment_type":"echannel","transaction_status":"pending","bill_key":"778347787706","biller_code":"70012"}"#;
    const MT_GOPAY_OK: &str = r#"{"status_code":"201","transaction_id":"231c79c5-e39e-4993-86da-cadcaee56c1d","payment_type":"gopay","transaction_status":"pending","actions":[{"name":"generate-qr-code","url":"https://api.sandbox.midtrans.com/v2/gopay/231c79c5/qr-code"},{"name":"deeplink-redirect","url":"https://simulator.sandbox.midtrans.com/gopay/ui/checkout?referenceid=Y0xwjoQ9uy"}]}"#;
    const MT_SHOPEEPAY_OK: &str = r#"{"status_code":"201","transaction_id":"bb379c3a-218b-47c7-9b0b-25f71f0f1231","payment_type":"shopeepay","transaction_status":"pending","actions":[{"name":"deeplink-redirect","url":"https://wsa.uat.wallet.airpay.co.id/universal-link/wallet/pay?token=abc"}]}"#;
    const MT_OVO_OK: &str = r#"{"status_code":"201","transaction_id":"781ea7c4-3fa3-41a3-a27f-a6ac1efc6c7e","payment_type":"ovo","transaction_status":"pending","payer_phone_number":"081111111111"}"#;
    const MT_CSTORE_ALFAMART_OK: &str = r#"{"status_code":"201","transaction_id":"d615df87-c96f-4f5c-9d35-2d740d54c1a9","payment_type":"cstore","transaction_status":"pending","payment_code":"8127740588870520","store":"alfamart"}"#;
    const MT_AKULAKU_OK: &str = r#"{"status_code":"201","transaction_id":"fa05cba0-8ea3-4e46-a2b1-daea2a01785c","payment_type":"akulaku","transaction_status":"pending","redirect_url":"https://api.sandbox.midtrans.com/v2/akulaku/redirect/fa05cba0-8ea3-4e46-a2b1-daea2a01785c"}"#;
    const MT_CARD_3DS_OK: &str = r#"{"status_code":"201","transaction_id":"47df99ca-f997-41bd-864e-8598ccf2fc27","payment_type":"credit_card","transaction_status":"pending","redirect_url":"https://api.sandbox.midtrans.com/v2/token/rba/redirect/48111111-1114-47df99ca","masked_card":"48111111-1114"}"#;
    const MT_SNAP_OK: &str = r#"{"token":"66e4fa55-fdac-4ef9-91b5-733b97d1b862","redirect_url":"https://app.sandbox.midtrans.com/snap/v2/vtweb/66e4fa55-fdac-4ef9-91b5-733b97d1b862"}"#;
    const MT_CHARGE_ERROR: &str = r#"{"status_code":"402","status_message":"Payment channel is not activated.","transaction_id":"781ea7c4-3fa3-41a3-a27f-a6ac1efc6c7e","payment_type":"bank_transfer","transaction_status":"deny"}"#;
    const MT_STATUS_SETTLEMENT: &str = r#"{"transaction_status":"settlement","transaction_id":"0d8178e1-c6c7-4ab4-81a6-893be9d924ab","status_code":"200","status_message":"Success, transaction is found","order_id":"QRIS-TEST-0001","gross_amount":"10000.00","currency":"IDR","payment_type":"qris"}"#;

    const XE_QRIS_OK: &str = r#"{"reference_id":"samp-qris-test-0001","payment_request_id":"pr-11111111-2222-4333-8444-555555555555","type":"PAY","country":"ID","currency":"IDR","request_amount":10000,"capture_method":"AUTOMATIC","channel_code":"QRIS","actions":[{"type":"PRESENT_TO_CUSTOMER","descriptor":"QR_STRING","value":"00020101021226570011ID.DANA.WWW"}],"status":"REQUIRES_ACTION"}"#;
    const XE_VA_OK: &str = r#"{"payment_request_id":"pr-11111111-2222-4333-8444-555555555556","type":"PAY","currency":"IDR","request_amount":50000,"channel_code":"BCA_VIRTUAL_ACCOUNT","channel_properties":{"display_name":"Ahmad Gunawan","virtual_account_number":"38165081234567890"},"actions":[{"type":"PRESENT_TO_CUSTOMER","descriptor":"VIRTUAL_ACCOUNT_NUMBER","value":"38165081234567890"}],"status":"REQUIRES_ACTION"}"#;
    const XE_RETAIL_OK: &str = r#"{"payment_request_id":"pr-11111111-2222-4333-8444-555555555559","type":"REUSABLE_PAYMENT_CODE","currency":"IDR","request_amount":50000,"channel_code":"ALFAMART","channel_properties":{"customer_name":"Ahmad Gunawan","payment_code":"8812345678901234"},"actions":[{"type":"PRESENT_TO_CUSTOMER","descriptor":"PAYMENT_CODE","value":"8812345678901234"}],"status":"ACCEPTING_PAYMENTS"}"#;
    const XE_EWALLET_OK: &str = r#"{"payment_request_id":"pr-11111111-2222-4333-8444-555555555557","type":"PAY","currency":"IDR","request_amount":25000,"channel_code":"DANA","actions":[{"type":"REDIRECT_CUSTOMER","descriptor":"WEB_URL","value":"https://checkout.xendit.co/web/ewallet/dana/abc123"},{"type":"REDIRECT_CUSTOMER","descriptor":"DEEPLINK_URL","value":"dana://checkout/abc123"}],"status":"REQUIRES_ACTION"}"#;
    const XE_OVO_OK: &str = r#"{"payment_request_id":"pr-11111111-2222-4333-8444-555555555558","type":"PAY","currency":"IDR","request_amount":25000,"channel_code":"OVO","channel_properties":{"mobile_number":"+6281234567890"},"actions":[],"status":"REQUIRES_ACTION"}"#;
    const XE_CARD_OK: &str = r#"{"payment_request_id":"pr-11111111-2222-4333-8444-55555555555a","payment_token_id":"pt-22222222-3333-4444-8555-666666666666","type":"PAY","currency":"IDR","request_amount":100000,"channel_code":"CARDS","actions":[{"type":"REDIRECT_CUSTOMER","descriptor":"WEB_URL","value":"https://checkout.xendit.co/web/cards/3ds/xyz789"}],"status":"REQUIRES_ACTION"}"#;
    const XE_PAYLATER_OK: &str = r#"{"payment_request_id":"pr-11111111-2222-4333-8444-55555555555b","type":"PAY","currency":"IDR","request_amount":300000,"channel_code":"KREDIVO","actions":[{"type":"REDIRECT_CUSTOMER","descriptor":"WEB_URL","value":"https://checkout.xendit.co/web/paylater/kredivo/def456"}],"status":"REQUIRES_ACTION"}"#;
    const XE_DD_OK: &str = r#"{"payment_request_id":"pr-11111111-2222-4333-8444-55555555555c","payment_token_id":"pt-33333333-4444-4555-8666-777777777777","latest_payment_id":"py-44444444-5555-4666-8777-888888888888","type":"PAY","currency":"IDR","request_amount":75000,"channel_code":"BRI_DIRECT_DEBIT","actions":[],"status":"SUCCEEDED"}"#;
    const XE_INVOICE_OK: &str = r#"{"id":"65f1a2b3c4d5e6f708192a3b","external_id":"samp-pay-test-hosted-0001","status":"PENDING","amount":50000,"currency":"IDR","invoice_url":"https://checkout.xendit.co/web/65f1a2b3c4d5e6f708192a3b"}"#;
    const XE_STATUS_OK: &str = r#"{"payment_request_id":"pr-11111111-2222-4333-8444-555555555555","type":"PAY","currency":"IDR","request_amount":10000,"channel_code":"QRIS","status":"SUCCEEDED","latest_payment_id":"py-66666666-7777-4888-8999-aaaaaaaaaaaa"}"#;
    const XE_ERROR: &str = r#"{"error_code":"CHANNEL_NOT_ACTIVATED","message":"Channel BCA_VIRTUAL_ACCOUNT is not activated for this account"}"#;

    // ---------- Midtrans create ----------

    #[test]
    fn midtrans_qris_create_request_and_parse() {
        let http = MockHttp::new(vec![(201, MT_QRIS_OK)]);
        let mut r = req(Provider::Midtrans, M_QRIS, "");
        r.amount_minor = 10_000;
        let created = midtrans_create(&cfg_midtrans(), &http, &r).unwrap();
        let call = http.call(0);
        assert_eq!(call.method, "POST");
        assert_eq!(call.url, "https://api.sandbox.midtrans.com/v2/charge");
        // base64("SB-Mid-server-TEST:")
        assert_eq!(
            header(&call, "Authorization"),
            Some("Basic U0ItTWlkLXNlcnZlci1URVNUOg==")
        );
        assert_eq!(header(&call, "Content-Type"), Some("application/json"));
        let b = body_json(&call);
        assert_eq!(b["payment_type"], "qris");
        assert_eq!(b["transaction_details"]["order_id"], "PAY-TEST-0001");
        assert_eq!(b["transaction_details"]["gross_amount"], 10_000);
        assert_eq!(b["qris"]["acquirer"], "gopay");
        assert_eq!(b["custom_expiry"]["expiry_duration"], 15);
        assert_eq!(b["custom_expiry"]["unit"], "minute");
        assert_eq!(b["item_details"][0]["price"], 10_000);
        assert_eq!(created.order_id, "PAY-TEST-0001");
        assert_eq!(created.provider_ref, "0d8178e1-c6c7-4ab4-81a6-893be9d924ab");
        assert_eq!(created.instruction_type, I_QR_STRING);
        assert_eq!(created.instruction_label, "QRIS");
        assert!(created.qr_string.starts_with("00020101021226620014"));
        assert_eq!(created.instruction_value, created.qr_string);
        assert!(created.qr_url.ends_with("/qr-code"));
    }

    #[test]
    fn midtrans_va_bca_and_permata() {
        let http = MockHttp::new(vec![(201, MT_VA_BCA_OK), (201, MT_VA_PERMATA_OK)]);
        let cfg = cfg_midtrans();
        let created = midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_VIRTUAL_ACCOUNT, "bca"),
        )
        .unwrap();
        let b = body_json(&http.call(0));
        assert_eq!(b["payment_type"], "bank_transfer");
        assert_eq!(b["bank_transfer"]["bank"], "bca");
        assert_eq!(created.instruction_type, I_VA_NUMBER);
        assert_eq!(created.instruction_value, "812785002530231");
        assert_eq!(created.instruction_label, "BCA");

        let created = midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_BANK_TRANSFER, "permata"),
        )
        .unwrap();
        assert_eq!(created.instruction_type, I_VA_NUMBER);
        assert_eq!(created.instruction_value, "850003072869607");
        assert_eq!(created.instruction_label, "Permata");
    }

    #[test]
    fn midtrans_mandiri_bill_echannel() {
        let http = MockHttp::new(vec![(201, MT_ECHANNEL_OK), (201, MT_ECHANNEL_OK)]);
        let cfg = cfg_midtrans();
        let created =
            midtrans_create(&cfg, &http, &req(Provider::Midtrans, M_MANDIRI_BILL, "")).unwrap();
        let b = body_json(&http.call(0));
        assert_eq!(b["payment_type"], "echannel");
        assert_eq!(b["echannel"]["bill_info1"], "Payment:");
        assert_eq!(created.instruction_type, I_BILL_KEY);
        assert_eq!(created.instruction_value, "70012/778347787706");
        assert_eq!(created.instruction_label, "Mandiri Bill Payment");
        // VA channel mandiri juga masuk echannel.
        midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_VIRTUAL_ACCOUNT, "mandiri"),
        )
        .unwrap();
        assert_eq!(body_json(&http.call(1))["payment_type"], "echannel");
    }

    #[test]
    fn midtrans_ewallets_gopay_shopeepay_ovo() {
        let http = MockHttp::new(vec![
            (201, MT_GOPAY_OK),
            (201, MT_SHOPEEPAY_OK),
            (201, MT_OVO_OK),
        ]);
        let cfg = cfg_midtrans();
        let created =
            midtrans_create(&cfg, &http, &req(Provider::Midtrans, M_EWALLET, "gopay")).unwrap();
        // callback example.com tidak dikirim (placeholder).
        assert!(body_json(&http.call(0)).get("gopay").is_none());
        assert_eq!(created.instruction_type, I_DEEPLINK);
        assert!(created.instruction_value.contains("simulator.sandbox"));
        assert_eq!(created.instruction_label, "GoPay");
        assert!(created.qr_url.ends_with("/qr-code"));

        let created = midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_EWALLET, "shopeepay"),
        )
        .unwrap();
        let b = body_json(&http.call(1));
        assert_eq!(b["payment_type"], "shopeepay");
        assert!(b["shopeepay"].is_object());
        assert_eq!(created.instruction_type, I_DEEPLINK);
        assert_eq!(created.instruction_label, "ShopeePay");

        let created =
            midtrans_create(&cfg, &http, &req(Provider::Midtrans, M_EWALLET, "ovo")).unwrap();
        let b = body_json(&http.call(2));
        assert_eq!(b["ovo"]["payer_phone_number"], "+6281234567890");
        assert!(b.get("custom_expiry").is_none()); // OVO jendela tetap 65s
        assert_eq!(created.instruction_type, I_NONE);
        assert_eq!(created.instruction_value, "081111111111");
        assert_eq!(created.instruction_label, "OVO");
    }

    #[test]
    fn midtrans_retail_paylater_card() {
        let http = MockHttp::new(vec![
            (201, MT_CSTORE_ALFAMART_OK),
            (201, MT_AKULAKU_OK),
            (201, MT_CARD_3DS_OK),
        ]);
        let cfg = cfg_midtrans();
        // alfamidi -> store alfamart (grup Alfamart).
        let created = midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_RETAIL_OUTLET, "alfamidi"),
        )
        .unwrap();
        let b = body_json(&http.call(0));
        assert_eq!(b["payment_type"], "cstore");
        assert_eq!(b["cstore"]["store"], "alfamart");
        assert_eq!(created.instruction_type, I_PAYMENT_CODE);
        assert_eq!(created.instruction_value, "8127740588870520");
        assert_eq!(created.instruction_label, "Alfamart");

        let created = midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_PAYLATER, "akulaku"),
        )
        .unwrap();
        let b = body_json(&http.call(1));
        assert_eq!(b["payment_type"], "akulaku");
        assert_eq!(b["customer_details"]["first_name"], "Ahmad Gunawan");
        assert_eq!(created.instruction_type, I_REDIRECT_URL);
        assert_eq!(created.checkout_url, created.instruction_value);
        assert_eq!(created.instruction_label, "Akulaku");

        let mut r = req(Provider::Midtrans, M_CARD, "");
        r.token_id = "tok-123".into();
        let created = midtrans_create(&cfg, &http, &r).unwrap();
        let b = body_json(&http.call(2));
        assert_eq!(b["payment_type"], "credit_card");
        assert_eq!(b["credit_card"]["token_id"], "tok-123");
        assert_eq!(b["credit_card"]["authentication"], true);
        assert!(b.get("custom_expiry").is_none());
        assert_eq!(created.instruction_type, I_REDIRECT_URL);
        assert_eq!(created.instruction_label, "Credit Card");
    }

    #[test]
    fn midtrans_snap_hosted_dana_and_snap_only_va() {
        let http = MockHttp::new(vec![(201, MT_SNAP_OK), (201, MT_SNAP_OK), (201, MT_SNAP_OK)]);
        let cfg = cfg_midtrans();
        let created = midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_HOSTED_CHECKOUT, "bca,dana"),
        )
        .unwrap();
        let call = http.call(0);
        assert_eq!(
            call.url,
            "https://app.sandbox.midtrans.com/snap/v1/transactions"
        );
        let b = body_json(&call);
        assert_eq!(b["enabled_payments"], json!(["bca_va", "dana"]));
        assert_eq!(b["credit_card"], Value::Null); // tidak diminta
        assert_eq!(b["expiry"]["duration"], 15);
        assert_eq!(created.instruction_type, I_REDIRECT_URL);
        assert_eq!(created.instruction_label, "Midtrans Snap");
        assert_eq!(created.provider_ref, "66e4fa55-fdac-4ef9-91b5-733b97d1b862");
        assert!(created.checkout_url.contains("/snap/v2/vtweb/"));

        // DANA e-wallet -> Snap enabled_payments=dana.
        midtrans_create(&cfg, &http, &req(Provider::Midtrans, M_EWALLET, "dana")).unwrap();
        assert!(http.call(1).url.contains("app.sandbox"));
        assert_eq!(body_json(&http.call(1))["enabled_payments"], json!(["dana"]));

        // VA danamon -> Snap danamon_va.
        midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_VIRTUAL_ACCOUNT, "danamon"),
        )
        .unwrap();
        assert_eq!(
            body_json(&http.call(2))["enabled_payments"],
            json!(["danamon_va"])
        );
    }

    #[test]
    fn midtrans_production_and_mock_base() {
        let http = MockHttp::new(vec![(201, MT_QRIS_OK), (201, MT_SNAP_OK)]);
        let mut cfg = cfg_midtrans();
        cfg.midtrans_production = true;
        midtrans_create(&cfg, &http, &req(Provider::Midtrans, M_QRIS, "")).unwrap();
        assert_eq!(http.call(0).url, "https://api.midtrans.com/v2/charge");
        cfg.mock_base = "http://127.0.0.1:9999/".into();
        midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_HOSTED_CHECKOUT, ""),
        )
        .unwrap();
        // mock_base menggantikan host Snap juga, slash ekor dibuang.
        assert_eq!(http.call(1).url, "http://127.0.0.1:9999/snap/v1/transactions");
    }

    #[test]
    fn midtrans_create_errors() {
        let cfg = cfg_midtrans();
        let http = MockHttp::new(vec![(402, MT_CHARGE_ERROR)]);
        let err = midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_VIRTUAL_ACCOUNT, "bca"),
        )
        .unwrap_err();
        assert_eq!(err, "Payment channel is not activated.");

        // Validasi lokal: tanpa panggilan HTTP.
        let http = MockHttp::new(vec![]);
        let mut r = req(Provider::Midtrans, M_EWALLET, "ovo");
        r.customer_phone.clear();
        assert!(midtrans_create(&cfg, &http, &r)
            .unwrap_err()
            .contains("customer_phone"));
        assert!(midtrans_create(&cfg, &http, &req(Provider::Midtrans, M_CARD, ""))
            .unwrap_err()
            .contains("token_id"));
        assert!(midtrans_create(
            &cfg,
            &http,
            &req(Provider::Midtrans, M_VIRTUAL_ACCOUNT, "xyz")
        )
        .unwrap_err()
        .contains("VA channel"));
        let mut r = req(Provider::Midtrans, M_QRIS, "");
        r.currency = "USD".into();
        assert!(midtrans_create(&cfg, &http, &r)
            .unwrap_err()
            .contains("only supports IDR"));
        assert_eq!(http.n_calls(), 0);
    }

    #[test]
    fn midtrans_status_mapping_cancel_refund() {
        let cfg = cfg_midtrans();
        let http = MockHttp::new(vec![(200, MT_STATUS_SETTLEMENT)]);
        let st = midtrans_status(&cfg, &http, "QRIS-TEST-0001").unwrap();
        let call = http.call(0);
        assert_eq!(call.method, "GET");
        assert_eq!(
            call.url,
            "https://api.sandbox.midtrans.com/v2/QRIS-TEST-0001/status"
        );
        assert_eq!(st.status, Status::Paid);
        assert_eq!(st.paid_amount_minor, Some(10_000));
        assert_eq!(st.provider_ref, "0d8178e1-c6c7-4ab4-81a6-893be9d924ab");

        for (raw, want) in [
            ("pending", Status::Pending),
            ("capture", Status::Paid),
            ("expire", Status::Expired),
            ("cancel", Status::Cancelled),
            ("deny", Status::Failed),
            ("failure", Status::Failed),
            ("refund", Status::Refunded),
            ("partial_refund", Status::Refunded),
        ] {
            let body = format!(
                r#"{{"status_code":"200","transaction_status":"{raw}","gross_amount":"44000.00"}}"#
            );
            let http = MockHttp::new(vec![(200, Box::leak(body.into_boxed_str()))]);
            assert_eq!(
                midtrans_status(&cfg, &http, "ORD-1").unwrap().status,
                want,
                "{raw}"
            );
        }
        // Status tak dikenal + status_code error.
        let http = MockHttp::new(vec![(
            200,
            r#"{"status_code":"200","transaction_status":"authorize"}"#,
        )]);
        assert!(midtrans_status(&cfg, &http, "ORD-1").is_err());
        let http = MockHttp::new(vec![(
            404,
            r#"{"status_code":"404","status_message":"Transaction doesn't exist."}"#,
        )]);
        assert_eq!(
            midtrans_status(&cfg, &http, "ORD-1").unwrap_err(),
            "Transaction doesn't exist."
        );

        let http = MockHttp::new(vec![
            (
                200,
                r#"{"status_code":"200","transaction_status":"cancel","gross_amount":"44000.00"}"#,
            ),
            (
                200,
                r#"{"status_code":"200","transaction_status":"refund","gross_amount":"44000.00"}"#,
            ),
        ]);
        midtrans_cancel(&cfg, &http, "ORD-1").unwrap();
        assert_eq!(http.call(0).method, "POST");
        assert!(http.call(0).url.ends_with("/v2/ORD-1/cancel"));
        assert_eq!(http.call(0).body, "{}");
        midtrans_refund(&cfg, &http, "ORD-1", 44_000, "salah kirim").unwrap();
        assert!(http.call(1).url.ends_with("/v2/ORD-1/refund"));
        let b = body_json(&http.call(1));
        assert_eq!(b["amount"], 44_000);
        assert_eq!(b["reason"], "salah kirim");
        assert!(b["refund_key"].as_str().unwrap().starts_with("RF-"));
    }

    // ---------- Xendit create ----------

    #[test]
    fn xendit_qris_create_request_and_parse() {
        let http = MockHttp::new(vec![(201, XE_QRIS_OK)]);
        let mut r = req(Provider::Xendit, M_QRIS, "");
        r.amount_minor = 10_000;
        let created = xendit_create(&cfg_xendit(), &http, &r).unwrap();
        let call = http.call(0);
        assert_eq!(call.method, "POST");
        assert_eq!(call.url, "https://api.xendit.co/v3/payment_requests");
        // base64("xnd_development_TEST:")
        assert_eq!(
            header(&call, "Authorization"),
            Some("Basic eG5kX2RldmVsb3BtZW50X1RFU1Q6")
        );
        assert_eq!(header(&call, "api-version"), Some("2024-11-11"));
        assert_eq!(header(&call, "Idempotency-key"), Some("PAY-TEST-0001"));
        let b = body_json(&call);
        assert_eq!(b["reference_id"], "PAY-TEST-0001");
        assert_eq!(b["type"], "PAY");
        assert_eq!(b["country"], "ID");
        assert_eq!(b["currency"], "IDR");
        assert_eq!(b["request_amount"], 10_000);
        assert_eq!(b["capture_method"], "AUTOMATIC");
        assert_eq!(b["channel_code"], "QRIS");
        assert!(b["channel_properties"]["expires_at"]
            .as_str()
            .unwrap()
            .ends_with('Z'));
        assert_eq!(b["metadata"]["reference"], "Ahmad");
        assert_eq!(
            created.provider_ref,
            "pr-11111111-2222-4333-8444-555555555555"
        );
        assert_eq!(created.instruction_type, I_QR_STRING);
        assert_eq!(created.instruction_label, "QRIS");
        assert!(created.qr_string.starts_with("00020101021226570011"));
    }

    #[test]
    fn xendit_va_and_retail() {
        let http = MockHttp::new(vec![(201, XE_VA_OK), (201, XE_RETAIL_OK)]);
        let cfg = cfg_xendit();
        let created =
            xendit_create(&cfg, &http, &req(Provider::Xendit, M_VIRTUAL_ACCOUNT, "bca"))
                .unwrap();
        let b = body_json(&http.call(0));
        assert_eq!(b["channel_code"], "BCA_VIRTUAL_ACCOUNT");
        assert_eq!(b["channel_properties"]["display_name"], "Ahmad Gunawan");
        assert_eq!(b["channel_properties"]["customer_name"], "Ahmad Gunawan");
        assert_eq!(created.instruction_type, I_VA_NUMBER);
        assert_eq!(created.instruction_value, "38165081234567890");
        assert_eq!(created.instruction_label, "BCA Virtual Account");

        let created = xendit_create(
            &cfg,
            &http,
            &req(Provider::Xendit, M_RETAIL_OUTLET, "alfamart"),
        )
        .unwrap();
        let b = body_json(&http.call(1));
        assert_eq!(b["type"], "REUSABLE_PAYMENT_CODE");
        assert_eq!(b["channel_code"], "ALFAMART");
        assert_eq!(created.instruction_type, I_PAYMENT_CODE);
        assert_eq!(created.instruction_value, "8812345678901234");
        assert_eq!(created.instruction_label, "Alfamart");
    }

    #[test]
    fn xendit_ewallet_ovo_paylater() {
        let http = MockHttp::new(vec![(201, XE_EWALLET_OK), (201, XE_OVO_OK), (201, XE_PAYLATER_OK)]);
        let cfg = cfg_xendit();
        let created =
            xendit_create(&cfg, &http, &req(Provider::Xendit, M_EWALLET, "dana")).unwrap();
        let b = body_json(&http.call(0));
        assert_eq!(b["channel_code"], "DANA");
        assert_eq!(
            b["channel_properties"]["success_return_url"],
            "https://example.com/payment/success"
        );
        assert_eq!(b["customer"]["type"], "INDIVIDUAL");
        assert_eq!(created.instruction_type, I_REDIRECT_URL);
        assert_eq!(
            created.instruction_value,
            "https://checkout.xendit.co/web/ewallet/dana/abc123"
        );
        assert_eq!(created.checkout_url, created.instruction_value);
        assert_eq!(created.instruction_label, "DANA");

        // OVO push: tanpa instruksi tetap sukses.
        let created =
            xendit_create(&cfg, &http, &req(Provider::Xendit, M_EWALLET, "ovo")).unwrap();
        assert_eq!(
            body_json(&http.call(1))["channel_properties"]["mobile_number"],
            "+6281234567890"
        );
        assert_eq!(created.instruction_type, I_NONE);
        assert_eq!(created.instruction_label, "OVO");

        let created = xendit_create(
            &cfg,
            &http,
            &req(Provider::Xendit, M_PAYLATER, "kredivo"),
        )
        .unwrap();
        assert_eq!(body_json(&http.call(2))["channel_code"], "KREDIVO");
        assert_eq!(created.instruction_type, I_REDIRECT_URL);
        assert_eq!(created.instruction_label, "Kredivo");
    }

    #[test]
    fn xendit_card_direct_debit_hosted() {
        let http = MockHttp::new(vec![(201, XE_CARD_OK), (201, XE_DD_OK), (201, XE_INVOICE_OK)]);
        let cfg = cfg_xendit();
        let mut r = req(Provider::Xendit, M_CARD, "");
        r.token_id = "pt-22222222-3333-4444-8555-666666666666".into();
        let created = xendit_create(&cfg, &http, &r).unwrap();
        let b = body_json(&http.call(0));
        assert_eq!(b["channel_code"], "CARDS");
        assert_eq!(b["payment_token_id"], "pt-22222222-3333-4444-8555-666666666666");
        assert_eq!(created.instruction_type, I_REDIRECT_URL);
        assert_eq!(created.instruction_label, "Card");

        let mut r = req(Provider::Xendit, M_DIRECT_DEBIT, "bri");
        r.token_id = "pt-33333333-4444-4555-8666-777777777777".into();
        let created = xendit_create(&cfg, &http, &r).unwrap();
        let b = body_json(&http.call(1));
        assert_eq!(b["channel_code"], "BRI_DIRECT_DEBIT");
        assert_eq!(b["payment_token_id"], "pt-33333333-4444-4555-8666-777777777777");
        assert_eq!(
            b["channel_properties"]["account_mobile_number"],
            "+6281234567890"
        );
        // provider_ref tetap pr-... (untuk status), bukan py-...
        assert_eq!(
            created.provider_ref,
            "pr-11111111-2222-4333-8444-55555555555c"
        );
        assert_eq!(created.instruction_label, "BRI Direct Debit");

        let created = xendit_create(
            &cfg,
            &http,
            &req(Provider::Xendit, M_HOSTED_CHECKOUT, ""),
        )
        .unwrap();
        let call = http.call(2);
        assert_eq!(call.url, "https://api.xendit.co/v2/invoices");
        assert_eq!(header(&call, "api-version"), None); // Invoice API v2
        assert_eq!(header(&call, "Idempotency-key"), Some("PAY-TEST-0001"));
        let b = body_json(&call);
        assert_eq!(b["external_id"], "PAY-TEST-0001");
        assert_eq!(b["amount"], 44_000);
        assert_eq!(b["invoice_duration"], 900);
        assert_eq!(b["should_send_email"], false);
        assert_eq!(created.provider_ref, "65f1a2b3c4d5e6f708192a3b");
        assert_eq!(created.instruction_type, I_REDIRECT_URL);
        assert_eq!(created.instruction_label, "Xendit Checkout");
        assert_eq!(
            created.checkout_url,
            "https://checkout.xendit.co/web/65f1a2b3c4d5e6f708192a3b"
        );
    }

    #[test]
    fn xendit_mock_base_and_errors() {
        let mut cfg = cfg_xendit();
        cfg.mock_base = "http://localhost:8080/".into();
        let http = MockHttp::new(vec![(403, XE_ERROR)]);
        let err = xendit_create(
            &cfg,
            &http,
            &req(Provider::Xendit, M_VIRTUAL_ACCOUNT, "bca"),
        )
        .unwrap_err();
        assert_eq!(http.call(0).url, "http://localhost:8080/v3/payment_requests");
        assert_eq!(
            err,
            "CHANNEL_NOT_ACTIVATED: Channel BCA_VIRTUAL_ACCOUNT is not activated for this account"
        );

        // Validasi lokal: tanpa panggilan HTTP.
        let http = MockHttp::new(vec![]);
        let cfg = cfg_xendit();
        let mut r = req(Provider::Xendit, M_EWALLET, "ovo");
        r.customer_phone.clear();
        assert!(xendit_create(&cfg, &http, &r)
            .unwrap_err()
            .contains("customer_phone"));
        assert!(xendit_create(&cfg, &http, &req(Provider::Xendit, M_CARD, ""))
            .unwrap_err()
            .contains("token_id"));
        assert!(xendit_create(&cfg, &http, &req(Provider::Xendit, M_DIRECT_DEBIT, "bri"))
            .unwrap_err()
            .contains("token_id"));
        assert!(xendit_create(&cfg, &http, &req(Provider::Xendit, M_MANDIRI_BILL, ""))
            .unwrap_err()
            .contains("no Mandiri bill"));
        assert!(xendit_create(
            &cfg,
            &http,
            &req(Provider::Xendit, M_VIRTUAL_ACCOUNT, "danamon")
        )
        .unwrap_err()
        .contains("no Danamon VA"));
        let mut r = req(Provider::Xendit, M_QRIS, "");
        r.currency = "USD".into();
        assert!(xendit_create(&cfg, &http, &r)
            .unwrap_err()
            .contains("IDR-only"));
        assert_eq!(http.n_calls(), 0);
    }

    #[test]
    fn xendit_status_mapping_and_hosted() {
        let cfg = cfg_xendit();
        let http = MockHttp::new(vec![(200, XE_STATUS_OK)]);
        let st = xendit_status(&cfg, &http, "pr-11111111-2222-4333-8444-555555555555").unwrap();
        let call = http.call(0);
        assert_eq!(call.method, "GET");
        assert_eq!(
            call.url,
            "https://api.xendit.co/v3/payment_requests/pr-11111111-2222-4333-8444-555555555555"
        );
        assert_eq!(header(&call, "api-version"), Some("2024-11-11"));
        assert_eq!(st.status, Status::Paid);
        assert_eq!(st.paid_amount_minor, Some(10_000));
        // py-... untuk refund.
        assert_eq!(st.provider_ref, "py-66666666-7777-4888-8999-aaaaaaaaaaaa");

        for (raw, want) in [
            ("PENDING", Status::Pending),
            ("REQUIRES_ACTION", Status::Pending),
            ("ACTIVE", Status::Pending),
            ("AWAITING_CAPTURE", Status::Pending),
            ("ACCEPTING_PAYMENTS", Status::Pending),
            ("COMPLETED", Status::Paid),
            ("PAID", Status::Paid),
            ("SETTLED", Status::Paid),
            ("EXPIRED", Status::Expired),
            ("CANCELLED", Status::Cancelled),
            ("CANCELED", Status::Cancelled),
            ("FAILED", Status::Failed),
            ("VOIDED", Status::Failed),
            ("REFUNDED", Status::Refunded),
        ] {
            let body = format!(r#"{{"status":"{raw}","amount":50000}}"#);
            let http = MockHttp::new(vec![(200, Box::leak(body.into_boxed_str()))]);
            let st = xendit_status(&cfg, &http, "pr-x").unwrap();
            assert_eq!(st.status, want, "{raw}");
            assert_eq!(st.paid_amount_minor, Some(50_000));
            assert_eq!(st.provider_ref, "pr-x"); // tanpa latest_payment_id
        }

        // Hosted invoice: id tanpa prefix pr- -> /v2/invoices, tanpa api-version.
        let http = MockHttp::new(vec![(200, XE_INVOICE_OK)]);
        let st = xendit_status(&cfg, &http, "65f1a2b3c4d5e6f708192a3b").unwrap();
        assert_eq!(
            http.call(0).url,
            "https://api.xendit.co/v2/invoices/65f1a2b3c4d5e6f708192a3b"
        );
        assert_eq!(header(&http.call(0), "api-version"), None);
        assert_eq!(st.status, Status::Pending);
        assert_eq!(st.paid_amount_minor, Some(50_000));

        let http = MockHttp::new(vec![(400, XE_ERROR)]);
        assert!(xendit_status(&cfg, &http, "pr-x")
            .unwrap_err()
            .starts_with("CHANNEL_NOT_ACTIVATED"));
    }

    #[test]
    fn xendit_cancel_and_refund() {
        let cfg = cfg_xendit();
        let http = MockHttp::new(vec![
            (200, r#"{"payment_request_id":"pr-1","status":"CANCELLED"}"#),
            (200, r#"{"id":"65f1a2b3c4d5e6f708192a3b","status":"EXPIRED"}"#),
            (201, r#"{"id":"rf-1","status":"SUCCEEDED"}"#),
        ]);
        xendit_cancel(&cfg, &http, "pr-1").unwrap();
        assert_eq!(http.call(0).method, "POST");
        assert_eq!(
            http.call(0).url,
            "https://api.xendit.co/v3/payment_requests/pr-1/cancel"
        );
        assert_eq!(header(&http.call(0), "api-version"), Some("2024-11-11"));
        assert_eq!(http.call(0).body, "{}");

        xendit_cancel(&cfg, &http, "65f1a2b3c4d5e6f708192a3b").unwrap();
        assert_eq!(
            http.call(1).url,
            "https://api.xendit.co/v2/invoices/65f1a2b3c4d5e6f708192a3b/expire"
        );
        assert_eq!(header(&http.call(1), "api-version"), None);

        xendit_refund(
            &cfg,
            &http,
            "py-66666666-7777-4888-8999-aaaaaaaaaaaa",
            10_000,
            "",
        )
        .unwrap();
        let call = http.call(2);
        assert_eq!(call.url, "https://api.xendit.co/v3/refunds");
        assert_eq!(header(&call, "api-version"), Some("2024-11-11"));
        assert!(header(&call, "Idempotency-key")
            .unwrap()
            .starts_with("RF-"));
        let b = body_json(&call);
        assert_eq!(b["payment_id"], "py-66666666-7777-4888-8999-aaaaaaaaaaaa");
        assert_eq!(b["amount"], 10_000);
        assert_eq!(b["reason"], "REQUESTED_BY_CUSTOMER");
        assert!(b["reference_id"].as_str().unwrap().starts_with("RF-"));

        // Error HTTP pada cancel/refund.
        let http = MockHttp::new(vec![(400, XE_ERROR), (400, XE_ERROR)]);
        assert!(xendit_cancel(&cfg, &http, "pr-1").is_err());
        assert!(xendit_refund(&cfg, &http, "py-1", 1, "x").is_err());
    }

    #[test]
    fn helpers_iso8601_and_minor() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(format_minor(10_000, "IDR"), "10000");
        assert_eq!(format_minor(1050, "USD"), "10.50");
        assert_eq!(format_minor(5, "USD"), "0.05");
        assert_eq!(parse_gross_amount("10000.00"), Some(10_000));
        assert_eq!(parse_gross_amount("10000.50"), None);
    }
}
