//! Verifikasi + parse webhook lima provider dan server listener-nya.
//!
//! Port perilaku asli samp-qris: `ParseMidtransWebhook` /
//! `ParseXenditWebhook` (providers.cpp), `VerifyStripeSignature` /
//! `ParseStripeWebhookEvent` / `VerifyNowPaymentsSignature` /
//! `ParseNowPaymentsWebhook` (stripe_nowpayments.cpp),
//! `BuildPayPalVerifyBody` / `ParsePayPalWebhookEvent` /
//! `PayPalVerifyWebhook` (paypal.cpp), routing + kode balas
//! `Manager::HandleWebhook` (manager.cpp), dan batas server
//! `webhook_server.cpp` (header 16 KiB, body 64 KiB, rate limit
//! 120/menit/IP, timeout baca 5 dtk, hanya path terkonfigurasi).
//!
//! Plain HTTP by design, sama seperti asli: terminasi HTTPS di
//! reverse proxy di depannya.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::Value;

use crate::crypto::{constant_time_eq, hmac_sha256_hex, hmac_sha512_hex, sha512_hex};
use crate::http::RealHttp;
use crate::types::{Config, Http, Provider, Status};

/// Satu event webhook yang sudah terverifikasi signature-nya.
///
/// `status == Status::None` berarti event dikenal tapi tidak mengubah
/// status invoice (mis. tipe event Stripe/PayPal yang tidak ditangani,
/// sama seperti asli yang meng-ack 200 dan mengabaikannya);
/// integrator cukup mengabaikannya. `needs_capture` menandai
/// CHECKOUT.ORDER.APPROVED PayPal yang menunggu capture.
#[derive(Debug, Clone)]
pub struct WebhookEvent {
    pub provider: Provider,
    pub order_id: String,
    pub status: Status,
    pub amount_minor: Option<i64>,
    pub provider_ref: String,
    /// Id event provider untuk dedup replay ("" bila tidak ada).
    pub event_id: String,
    /// Capture id PayPal/Stripe bila event membawanya.
    pub capture_id: String,
    pub needs_capture: bool,
}

impl WebhookEvent {
    fn new(provider: Provider) -> Self {
        Self {
            provider,
            order_id: String::new(),
            status: Status::None,
            amount_minor: None,
            provider_ref: String::new(),
            event_id: String::new(),
            capture_id: String::new(),
            needs_capture: false,
        }
    }
}

// ---------------- helper JSON / uang (port qris_core + provider) ----

fn json_str(j: &Value, key: &str) -> String {
    j.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Id yang bisa string, angka (payment_id NOWPayments), atau objek
/// expanded ber-`id` (payment_intent Stripe).
fn json_id_str(j: &Value, key: &str) -> String {
    match j.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                String::new()
            }
        }
        Some(v @ Value::Object(_)) => json_str(v, "id"),
        _ => String::new(),
    }
}

/// Integer yang bisa angka atau string numerik; -1 bila absen.
fn json_int(j: &Value, key: &str) -> i64 {
    match j.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|u| u as i64))
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(-1),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(-1),
        _ => -1,
    }
}

/// `ParseGrossAmount` asli: "10000.00" -> 10000; pecahan harus nol
/// semua (tidak ada sen di QRIS IDR).
fn parse_gross_amount(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !frac.bytes().all(|c| c == b'0') {
        return None;
    }
    whole.parse().ok()
}

/// `JsonAmount` asli: angka apa adanya, string lewat gross amount.
fn json_amount(j: &Value, key: &str) -> i64 {
    match j.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|u| u as i64))
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(-1),
        Some(Value::String(s)) => parse_gross_amount(s).unwrap_or(-1),
        _ => -1,
    }
}

/// Eksponen minor unit per mata uang, tabel persis `CurrencyExponent`.
fn currency_exponent(cur: &str) -> Option<u32> {
    Some(match cur {
        "IDR" | "JPY" | "KRW" | "VND" | "CLP" => 0,
        "USD" | "EUR" | "GBP" | "SGD" | "MYR" | "AUD" | "PHP" | "THB" | "INR" | "BRL" | "MXN"
        | "CAD" | "NZD" | "HKD" | "TWD" | "CNY" | "PLN" | "SEK" | "NOK" | "DKK" | "CHF" | "ZAR"
        | "AED" | "SAR" | "TRY" | "RUB" | "UAH" | "CZK" | "HUF" => 2,
        "KWD" | "BHD" | "OMR" => 3,
        _ => return None,
    })
}

/// `ParseMinor` asli: string desimal ke minor unit, presisi berlebih
/// ditolak.
fn parse_minor(s: &str, cur: &str) -> Option<i64> {
    let exp = currency_exponent(cur)? as usize;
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
    if !whole.bytes().all(|c| c.is_ascii_digit()) || !frac.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut digits = whole.to_string();
    digits.push_str(frac);
    for _ in frac.len()..exp {
        digits.push('0');
    }
    digits.parse().ok()
}

fn amount_opt(v: i64) -> Option<i64> {
    (v >= 0).then_some(v)
}

fn parse_body(body: &str, who: &str) -> Result<Value, String> {
    serde_json::from_str(body).map_err(|e| format!("{who} webhook parse: {e}"))
}

// ---------------- Midtrans ----------------

fn midtrans_status(s: &str) -> Status {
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

/// Verifikasi + parse webhook Midtrans:
/// `signature_key = SHA512(order_id + status_code + gross_amount + server_key)`.
pub fn parse_midtrans_webhook(body: &str, server_key: &str) -> Result<WebhookEvent, String> {
    let j = parse_body(body, "midtrans")?;
    let mut ev = WebhookEvent::new(Provider::Midtrans);
    ev.order_id = json_str(&j, "order_id");
    ev.provider_ref = json_str(&j, "transaction_id");
    let status_code = json_str(&j, "status_code");
    let gross = json_str(&j, "gross_amount");
    let signature = json_str(&j, "signature_key");
    if ev.order_id.is_empty() || status_code.is_empty() || gross.is_empty() || signature.is_empty()
    {
        return Err("missing webhook fields".to_string());
    }
    let expected =
        sha512_hex(format!("{}{}{}{}", ev.order_id, status_code, gross, server_key).as_bytes());
    if !constant_time_eq(expected.as_bytes(), signature.as_bytes()) {
        return Err("signature mismatch".to_string());
    }
    ev.status = midtrans_status(&json_str(&j, "transaction_status"));
    ev.amount_minor = parse_gross_amount(&gross);
    Ok(ev)
}

// ---------------- Xendit ----------------

fn xendit_status(s: &str) -> Status {
    match s {
        "PENDING" | "REQUIRES_ACTION" | "ACTIVE" | "AWAITING_CAPTURE" => Status::Pending,
        "SUCCEEDED" | "COMPLETED" | "PAID" | "SETTLED" => Status::Paid,
        "EXPIRED" => Status::Expired,
        "CANCELLED" | "CANCELED" => Status::Cancelled,
        "FAILED" | "VOIDED" => Status::Failed,
        _ => Status::None,
    }
}

/// Verifikasi + parse webhook Xendit: header `x-callback-token` harus
/// sama persis (constant-time) dengan token terkonfigurasi; token
/// kosong tidak pernah lolos, sama seperti asli.
pub fn parse_xendit_webhook(
    body: &str,
    callback_token_header: &str,
    expected_token: &str,
) -> Result<WebhookEvent, String> {
    if expected_token.is_empty()
        || !constant_time_eq(callback_token_header.as_bytes(), expected_token.as_bytes())
    {
        return Err("callback token mismatch".to_string());
    }
    let j = parse_body(body, "xendit")?;
    let event = json_str(&j, "event");
    let data = match j.get("data") {
        Some(d @ Value::Object(_)) => d.clone(),
        _ => j.clone(),
    };
    let mut ev = WebhookEvent::new(Provider::Xendit);
    ev.provider_ref = json_str(&data, "payment_request_id");
    if ev.provider_ref.is_empty() {
        ev.provider_ref = json_str(&data, "id");
    }
    ev.capture_id = json_str(&data, "payment_id");
    ev.order_id = json_str(&data, "reference_id");
    if ev.order_id.is_empty() {
        ev.order_id = json_str(&data, "external_id"); // hosted invoice
    }
    let mut amount = json_amount(&data, "request_amount");
    if amount < 0 {
        amount = json_amount(&data, "amount");
    }
    ev.amount_minor = amount_opt(amount);
    ev.status = xendit_status(&json_str(&data, "status"));
    if event == "refund.succeeded" {
        ev.status = Status::Refunded;
    }
    if ev.status == Status::None {
        if event == "payment.capture" || event.contains("succeeded") || event == "qr.payment" {
            ev.status = Status::Paid;
        } else if event == "payment_request.expiry" || event.contains("expired") {
            ev.status = Status::Expired;
        } else if event == "payment.failure" || event.contains("failed") {
            ev.status = Status::Failed;
        } else if event == "refund.succeeded" {
            ev.status = Status::Refunded;
        }
    }
    // Webhook QR Codes API: data.qr_id + status COMPLETED.
    if ev.provider_ref.is_empty() {
        ev.provider_ref = json_str(&data, "qr_id");
    }
    if ev.status == Status::None || (ev.order_id.is_empty() && ev.provider_ref.is_empty()) {
        return Err("unrecognized xendit webhook".to_string());
    }
    Ok(ev)
}

// ---------------- Stripe ----------------

/// Verifikasi header `Stripe-Signature`: `t=<epoch>,v1=<hex>` dengan
/// `v1 = HMAC-SHA256(webhook_secret, "<t>.<raw body>")`, toleransi
/// timestamp 300 detik (0 = lewati cek waktu, sama seperti asli).
/// `v0` legacy sengaja diabaikan.
pub fn verify_stripe_signature(
    raw_body: &str,
    sig_header: &str,
    secret: &str,
    now_epoch: i64,
) -> Result<(), String> {
    if secret.is_empty() {
        return Err("stripe webhook secret not configured".to_string());
    }
    if sig_header.trim().is_empty() {
        return Err("missing stripe-signature header".to_string());
    }
    let mut timestamp = String::new();
    let mut signatures = Vec::new();
    for part in sig_header.split(',') {
        if let Some((key, value)) = part.trim().split_once('=') {
            match key.trim() {
                "t" if timestamp.is_empty() => timestamp = value.trim().to_string(),
                "v1" => signatures.push(value.trim().to_ascii_lowercase()),
                _ => {}
            }
        }
    }
    if timestamp.is_empty() {
        return Err("stripe-signature missing timestamp".to_string());
    }
    if signatures.is_empty() {
        return Err("stripe-signature missing v1".to_string());
    }
    let t: i64 = timestamp
        .parse()
        .map_err(|_| "stripe-signature bad timestamp".to_string())?;
    if now_epoch > 0 && (now_epoch - t).abs() > 300 {
        return Err("stripe-signature timestamp outside tolerance".to_string());
    }
    let expected = hmac_sha256_hex(
        secret.as_bytes(),
        format!("{timestamp}.{raw_body}").as_bytes(),
    );
    if signatures
        .iter()
        .any(|sig| constant_time_eq(expected.as_bytes(), sig.as_bytes()))
    {
        Ok(())
    } else {
        Err("stripe signature mismatch".to_string())
    }
}

/// Parse event Stripe (signature dicek terpisah oleh
/// [`verify_stripe_signature`]). Tipe tak dikenal menghasilkan
/// `status == Status::None`, bukan error — asli meng-ack-nya.
pub fn parse_stripe_webhook(body: &str) -> Result<WebhookEvent, String> {
    let j = parse_body(body, "stripe")?;
    let mut ev = WebhookEvent::new(Provider::Stripe);
    ev.event_id = json_str(&j, "id");
    let ty = json_str(&j, "type");
    let obj = j
        .get("data")
        .and_then(|d| d.get("object"))
        .filter(|o| o.is_object())
        .ok_or("stripe webhook missing data.object")?;
    let metadata = obj.get("metadata").cloned().unwrap_or(Value::Null);
    ev.order_id = json_str(obj, "client_reference_id");
    if ev.order_id.is_empty() {
        ev.order_id = json_str(&metadata, "order_id");
    }
    match ty.as_str() {
        "checkout.session.completed"
        | "checkout.session.async_payment_succeeded"
        | "checkout.session.async_payment_failed"
        | "checkout.session.expired" => {
            ev.provider_ref = json_str(obj, "id");
            ev.capture_id = json_id_str(obj, "payment_intent");
            ev.amount_minor = amount_opt(json_int(obj, "amount_total"));
            ev.status = if ty == "checkout.session.expired" {
                Status::Expired
            } else if ty == "checkout.session.async_payment_failed" {
                Status::Failed
            } else if json_str(obj, "payment_status") == "paid" {
                Status::Paid
            } else {
                Status::Pending // completed tapi dana async belum masuk
            };
        }
        "payment_intent.succeeded" | "payment_intent.payment_failed" => {
            ev.capture_id = json_str(obj, "id");
            let mut amount = json_int(obj, "amount_received");
            if amount < 0 {
                amount = json_int(obj, "amount");
            }
            ev.amount_minor = amount_opt(amount);
            ev.status = if ty == "payment_intent.succeeded" {
                Status::Paid
            } else {
                Status::Failed
            };
        }
        "charge.refunded" => {
            ev.provider_ref = json_str(obj, "id"); // ch_...
            ev.capture_id = json_id_str(obj, "payment_intent");
            // Jumlah charge penuh (bukan amount_refunded) agar binding
            // jumlah tetap cocok pada refund sebagian, seperti asli.
            let mut amount = json_int(obj, "amount");
            if amount < 0 {
                amount = json_int(obj, "amount_refunded");
            }
            ev.amount_minor = amount_opt(amount);
            ev.status = Status::Refunded;
        }
        _ => {}
    }
    Ok(ev)
}

// ---------------- NOWPayments ----------------

fn nowpayments_status(s: &str) -> Status {
    match s {
        "waiting" | "confirming" | "confirmed" | "sending" | "partially_paid" => Status::Pending,
        "finished" => Status::Paid,
        "failed" => Status::Failed,
        "expired" => Status::Expired,
        "refunded" => Status::Refunded,
        _ => Status::None,
    }
}

/// Format double seperti `JSON.stringify` JS (port `JsNumber` asli):
/// round-trip terpendek, notasi tetap untuk 1e-6 <= |v| < 1e21,
/// eksponen tanpa nol di depan. Perlu agar JSON kanonik IPN cocok
/// persis dengan signer NOWPayments (mis. 10.0 -> "10", 1.23e-6 ->
/// "0.00000123").
fn js_number(v: f64) -> String {
    if !v.is_finite() {
        return "null".to_string();
    }
    if v == 0.0 {
        return "0".to_string();
    }
    let sign = if v < 0.0 { "-" } else { "" };
    let av = v.abs();
    let mut digits = String::new();
    let mut exp10 = 0i32;
    for prec in 0..=16usize {
        let s = format!("{av:.prec$e}");
        if s.parse::<f64>() == Ok(av) || prec == 16 {
            let (mantissa, exp) = s.split_once('e').unwrap();
            exp10 = exp.parse().unwrap_or(0);
            digits = mantissa.chars().filter(|c| *c != '.').collect();
            break;
        }
    }
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let k = digits.len() as i32;
    let n = exp10 + 1; // value = digits * 10^(n-k), istilah spek JS
    let mut out = sign.to_string();
    if k <= n && n <= 21 {
        out += &digits;
        out += &"0".repeat((n - k) as usize);
    } else if 0 < n && n <= 21 {
        out += &digits[..n as usize];
        out += ".";
        out += &digits[n as usize..];
    } else if -6 < n && n <= 0 {
        out += "0.";
        out += &"0".repeat((-n) as usize);
        out += &digits;
    } else {
        out += &digits[..1];
        if k > 1 {
            out += ".";
            out += &digits[1..];
        }
        out += "e";
        out += if n - 1 >= 0 { "+" } else { "-" };
        out += &(n - 1).abs().to_string();
    }
    out
}

fn append_json_escaped(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c), // UTF-8 passthrough, seperti JS
        }
    }
    out.push('"');
}

/// `JSON.stringify(sortObject(body))` per docs IPN NOWPayments: kunci
/// objek terurut alfabet rekursif, separator kompak. Dengan
/// `array_as_object` meniru sortObject referensi mereka secara
/// literal (array JS adalah objek: [a,b] -> {"0":a,"1":b}); varian
/// polos mempertahankan array. Payload IPN normalnya tanpa array,
/// jadi keduanya sepakat; menerima salah satu aman karena keduanya
/// HMAC atas body ter-parse yang sama dengan secret yang sama.
fn append_sorted_json(j: &Value, out: &mut String, array_as_object: bool) {
    match j {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                append_json_escaped(k, out);
                out.push(':');
                append_sorted_json(v, out, array_as_object);
            }
            out.push('}');
        }
        Value::Array(arr) if array_as_object => {
            let mut entries: Vec<(String, &Value)> = arr
                .iter()
                .enumerate()
                .map(|(i, v)| (i.to_string(), v))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                append_json_escaped(k, out);
                out.push(':');
                append_sorted_json(v, out, array_as_object);
            }
            out.push('}');
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, el) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                append_sorted_json(el, out, array_as_object);
            }
            out.push(']');
        }
        Value::String(s) => append_json_escaped(s, out),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                out.push_str(&js_number(f));
            } else {
                out.push_str("null");
            }
        }
        Value::Null => out.push_str("null"),
    }
}

/// Verifikasi header `x-nowpayments-sig`:
/// HMAC-SHA512(ipn_secret, JSON body diserialisasi ulang dengan kunci
/// terurut) hex. Body mentah TIDAK ditandatangani apa adanya.
pub fn verify_nowpayments_signature(raw_body: &str, sig_header: &str, ipn_secret: &str) -> bool {
    if ipn_secret.is_empty() {
        return false;
    }
    let given = sig_header.trim().to_ascii_lowercase();
    if given.is_empty() {
        return false;
    }
    let Ok(j) = serde_json::from_str::<Value>(raw_body) else {
        return false;
    };
    if !j.is_object() {
        return false;
    }
    for array_as_object in [false, true] {
        let mut canonical = String::new();
        append_sorted_json(&j, &mut canonical, array_as_object);
        let expected = hmac_sha512_hex(ipn_secret.as_bytes(), canonical.as_bytes());
        if constant_time_eq(expected.as_bytes(), given.as_bytes()) {
            return true;
        }
    }
    false
}

/// Teks desimal field angka/string JSON ("" bila absen/lain).
fn json_decimal(j: &Value, key: &str) -> String {
    match j.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                js_number(f)
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// Parse IPN NOWPayments (signature dicek terpisah). Status tak
/// dikenal menghasilkan `Status::None`, bukan error, seperti asli
/// yang tetap meng-ack-nya sesudah signature lolos.
pub fn parse_nowpayments_webhook(body: &str) -> Result<WebhookEvent, String> {
    let j = parse_body(body, "nowpayments")?;
    let mut ev = WebhookEvent::new(Provider::NowPayments);
    ev.order_id = json_str(&j, "order_id");
    ev.provider_ref = json_id_str(&j, "payment_id");
    ev.status = nowpayments_status(&json_str(&j, "payment_status"));
    // price_amount + price_currency -> minor; None bila tidak bisa
    // direpresentasikan persis di minor unit mata uangnya.
    let currency = json_str(&j, "price_currency").to_ascii_uppercase();
    let price = json_decimal(&j, "price_amount");
    if !price.is_empty() && !currency.is_empty() {
        ev.amount_minor = parse_minor(&price, &currency);
    }
    Ok(ev)
}

// ---------------- PayPal ----------------

/// Bangun body `POST /v1/notifications/verify-webhook-signature`.
/// `webhook_event` adalah JSON event mentah persis kiriman PayPal,
/// disematkan verbatim (parse+reserialize mengubah urutan
/// kunci/format angka dan merusak verifikasi).
pub fn build_paypal_verify_body(
    auth_algo: &str,
    cert_url: &str,
    transmission_id: &str,
    transmission_sig: &str,
    transmission_time: &str,
    webhook_id: &str,
    raw_body: &str,
) -> String {
    let quoted = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        "{{\"auth_algo\":{},\"cert_url\":{},\"transmission_id\":{},\
         \"transmission_sig\":{},\"transmission_time\":{},\"webhook_id\":{},\
         \"webhook_event\":{}}}",
        quoted(auth_algo),
        quoted(cert_url),
        quoted(transmission_id),
        quoted(transmission_sig),
        quoted(transmission_time),
        quoted(webhook_id),
        if raw_body.is_empty() { "{}" } else { raw_body },
    )
}

/// Parse hasil verify PayPal: `Ok(true)` hanya untuk
/// `verification_status == "SUCCESS"`.
pub fn parse_paypal_verify_result(body: &str) -> Result<bool, String> {
    let j: Value = serde_json::from_str(body).map_err(|e| format!("paypal verify parse: {e}"))?;
    Ok(json_str(&j, "verification_status") == "SUCCESS")
}

fn paypal_base_url(cfg: &Config) -> String {
    if !cfg.mock_base.is_empty() {
        cfg.mock_base.trim_end_matches('/').to_string()
    } else if cfg.paypal_production {
        "https://api-m.paypal.com".to_string()
    } else {
        "https://api-m.sandbox.paypal.com".to_string()
    }
}

/// Verifikasi webhook PayPal lewat API verify mereka (OAuth
/// client-credentials lalu verify-webhook-signature), port
/// `PayPalVerifyWebhook` + `PayPalRequest` asli tanpa cache token
/// (webhook volume rendah; token diambil segar tiap verifikasi).
/// Header dicari case-insensitive dari daftar `headers`.
pub fn verify_paypal_webhook(
    cfg: &Config,
    headers: &[(String, String)],
    raw_body: &str,
    http: &dyn Http,
) -> Result<(), String> {
    if cfg.paypal_webhook_id.is_empty() {
        return Err("paypal_webhook_id not configured; cannot verify webhook".to_string());
    }
    let header = |name: &str| -> String {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let auth_algo = header("paypal-auth-algo");
    let cert_url = header("paypal-cert-url");
    let transmission_id = header("paypal-transmission-id");
    let transmission_sig = header("paypal-transmission-sig");
    let transmission_time = header("paypal-transmission-time");
    if auth_algo.is_empty()
        || cert_url.is_empty()
        || transmission_id.is_empty()
        || transmission_sig.is_empty()
        || transmission_time.is_empty()
    {
        return Err("missing PAYPAL-* webhook signature headers".to_string());
    }
    if cfg.paypal_client_id.is_empty() || cfg.paypal_client_secret.is_empty() {
        return Err("paypal client id/secret not configured".to_string());
    }
    let base = paypal_base_url(cfg);
    let basic = base64::engine::general_purpose::STANDARD.encode(format!(
        "{}:{}",
        cfg.paypal_client_id, cfg.paypal_client_secret
    ));
    let (status, resp) = http.request(
        "POST",
        &format!("{base}/v1/oauth2/token"),
        &[
            ("Authorization".to_string(), format!("Basic {basic}")),
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        "grant_type=client_credentials",
    )?;
    if !(200..300).contains(&status) {
        return Err(format!("paypal oauth HTTP {status}"));
    }
    let token_json: Value =
        serde_json::from_str(&resp).map_err(|e| format!("paypal oauth parse: {e}"))?;
    let token = json_str(&token_json, "access_token");
    if token.is_empty() {
        return Err("paypal oauth response missing access_token".to_string());
    }
    let body = build_paypal_verify_body(
        &auth_algo,
        &cert_url,
        &transmission_id,
        &transmission_sig,
        &transmission_time,
        &cfg.paypal_webhook_id,
        raw_body,
    );
    let (status, resp) = http.request(
        "POST",
        &format!("{base}/v1/notifications/verify-webhook-signature"),
        &[
            ("Authorization".to_string(), format!("Bearer {token}")),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        &body,
    )?;
    if !(200..300).contains(&status) {
        return Err(format!("paypal verify HTTP {status}"));
    }
    match parse_paypal_verify_result(&resp)? {
        true => Ok(()),
        false => Err("paypal webhook verification_status != SUCCESS".to_string()),
    }
}

/// Objek uang PayPal {currency_code, value} -> minor unit.
fn parse_paypal_money(money: &Value) -> Option<i64> {
    let cur = json_str(money, "currency_code");
    let value = json_str(money, "value");
    if cur.is_empty() || value.is_empty() {
        return None;
    }
    parse_minor(&value, &cur.to_ascii_uppercase())
}

/// Parse event webhook PayPal (verifikasi lewat
/// [`verify_paypal_webhook`]). Tipe tak dikenal menghasilkan
/// `Status::None`, bukan error — asli meng-ack agar PayPal tidak
/// me-retry event yang tidak dilanggan.
pub fn parse_paypal_webhook(body: &str) -> Result<WebhookEvent, String> {
    let j = parse_body(body, "paypal")?;
    let mut ev = WebhookEvent::new(Provider::PayPal);
    ev.event_id = json_str(&j, "id");
    let event_type = json_str(&j, "event_type");
    let resource = j.get("resource").cloned().unwrap_or(Value::Null);
    let resource_id = json_str(&resource, "id");
    // Event capture/refund membawa order id PayPal di
    // supplementary_data.related_ids.order_id (provider_ref kita).
    let related = resource
        .get("supplementary_data")
        .and_then(|s| s.get("related_ids"))
        .cloned()
        .unwrap_or(Value::Null);
    let related_order_id = json_str(&related, "order_id");
    let related_capture_id = json_str(&related, "capture_id");

    match event_type.as_str() {
        "CHECKOUT.ORDER.APPROVED" | "CHECKOUT.ORDER.COMPLETED" => {
            ev.provider_ref = resource_id;
            let pu = resource
                .get("purchase_units")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .cloned()
                .unwrap_or(Value::Null);
            ev.order_id = json_str(&pu, "reference_id");
            if let Some(amount) = pu.get("amount") {
                ev.amount_minor = parse_paypal_money(amount);
            }
            if event_type == "CHECKOUT.ORDER.APPROVED" {
                ev.status = Status::Pending;
                ev.needs_capture = true;
            } else {
                let capture = pu
                    .get("payments")
                    .and_then(|p| p.get("captures"))
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .cloned()
                    .unwrap_or(Value::Null);
                ev.capture_id = json_str(&capture, "id");
                if let Some(amount) = capture.get("amount") {
                    if let Some(minor) = parse_paypal_money(amount) {
                        ev.amount_minor = Some(minor);
                    }
                }
                ev.status = Status::Paid;
            }
        }
        "PAYMENT.CAPTURE.COMPLETED"
        | "PAYMENT.CAPTURE.DENIED"
        | "PAYMENT.CAPTURE.DECLINED"
        | "PAYMENT.CAPTURE.PENDING" => {
            ev.capture_id = resource_id;
            ev.provider_ref = related_order_id;
            ev.order_id = json_str(&resource, "invoice_id");
            if let Some(amount) = resource.get("amount") {
                ev.amount_minor = parse_paypal_money(amount);
            }
            ev.status = match event_type.as_str() {
                "PAYMENT.CAPTURE.COMPLETED" => Status::Paid,
                "PAYMENT.CAPTURE.PENDING" => Status::Pending,
                _ => Status::Failed,
            };
        }
        "PAYMENT.CAPTURE.REFUNDED" | "PAYMENT.CAPTURE.REVERSED" => {
            ev.capture_id = related_capture_id;
            ev.provider_ref = related_order_id;
            ev.order_id = json_str(&resource, "invoice_id");
            if let Some(amount) = resource.get("amount") {
                ev.amount_minor = parse_paypal_money(amount);
            }
            ev.status = Status::Refunded;
        }
        _ => {}
    }
    Ok(ev)
}

// ---------------- server listener ----------------

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const RATE_LIMIT_PER_MINUTE: usize = 120;

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Path webhook per provider; kosong = default asli config.hpp.
fn webhook_paths(cfg: &Config) -> [(Provider, String); 5] {
    let pick = |v: &str, default: &str| {
        if v.is_empty() {
            default.to_string()
        } else {
            v.to_string()
        }
    };
    [
        (
            Provider::Midtrans,
            pick(&cfg.webhook_path_midtrans, "/qris/midtrans"),
        ),
        (
            Provider::Xendit,
            pick(&cfg.webhook_path_xendit, "/qris/xendit"),
        ),
        (
            Provider::PayPal,
            pick(&cfg.webhook_path_paypal, "/payment/paypal"),
        ),
        (
            Provider::Stripe,
            pick(&cfg.webhook_path_stripe, "/payment/stripe"),
        ),
        (
            Provider::NowPayments,
            pick(&cfg.webhook_path_nowpayments, "/payment/nowpayments"),
        ),
    ]
}

/// Bind listener webhook (`webhook_bind` kosong = 127.0.0.1, default
/// aman asli). Kembalikan listener + port aktual (port 0 di cfg =
/// port acak, untuk test). Integrator yang butuh tahu port-nya
/// memakai ini lalu [`serve_webhook_listener`] di thread-nya.
pub fn bind_webhook_server(cfg: &Config) -> Result<(TcpListener, u16), String> {
    let bind = if cfg.webhook_bind.is_empty() {
        "127.0.0.1"
    } else {
        cfg.webhook_bind.as_str()
    };
    let listener = TcpListener::bind((bind, cfg.webhook_port))
        .map_err(|e| format!("bind failed on {bind}:{}: {e}", cfg.webhook_port))?;
    let port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(cfg.webhook_port);
    Ok((listener, port))
}

/// Loop terima koneksi (blocking, satu thread per koneksi seperti
/// asli). Event terverifikasi diteruskan ke `on_event`; balas
/// 200 `{"ok":true}` / kode gagal `{"ok":false}` persis asli:
/// 405 bukan POST, 404 path tak dikenal, 413 header/body kegedean,
/// 429 rate limit, 400 request line rusak, 401 signature/token
/// gagal. Event terverifikasi berstatus `Status::None` tetap
/// diteruskan dan di-ack 200 (integrator mengabaikannya).
pub fn serve_webhook_listener(
    listener: TcpListener,
    cfg: Config,
    on_event: impl Fn(WebhookEvent) + Send + Sync + 'static,
) -> Result<(), String> {
    let cfg = Arc::new(cfg);
    let on_event = Arc::new(on_event);
    let hits: Arc<Mutex<HashMap<String, Vec<i64>>>> = Arc::new(Mutex::new(HashMap::new()));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let peer_ip = stream
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|_| "?".to_string());
        let cfg = Arc::clone(&cfg);
        let on_event = Arc::clone(&on_event);
        let hits = Arc::clone(&hits);
        std::thread::spawn(move || {
            handle_client(stream, &peer_ip, &cfg, &on_event, &hits);
        });
    }
    Ok(())
}

/// Bind + serve sekaligus (blocking). Jalankan di thread integrator.
pub fn run_webhook_server(
    cfg: Config,
    on_event: impl Fn(WebhookEvent) + Send + Sync + 'static,
) -> Result<(), String> {
    let (listener, _port) = bind_webhook_server(&cfg)?;
    serve_webhook_listener(listener, cfg, on_event)
}

fn rate_limited(hits: &Mutex<HashMap<String, Vec<i64>>>, ip: &str) -> bool {
    let now = now_epoch();
    let Ok(mut map) = hits.lock() else {
        return false;
    };
    let v = map.entry(ip.to_string()).or_default();
    v.retain(|t| now - t < 60);
    if v.len() >= RATE_LIMIT_PER_MINUTE {
        return true;
    }
    v.push(now);
    false
}

fn respond(stream: &mut TcpStream, code: u16) {
    let text = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    };
    let body = if code == 200 {
        "{\"ok\":true}"
    } else {
        "{\"ok\":false}"
    };
    let resp = format!(
        "HTTP/1.1 {code} {text}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn handle_client(
    mut stream: TcpStream,
    peer_ip: &str,
    cfg: &Config,
    on_event: &Arc<impl Fn(WebhookEvent) + Send + Sync>,
    hits: &Mutex<HashMap<String, Vec<i64>>>,
) {
    if rate_limited(hits, peer_ip) {
        respond(&mut stream, 429);
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_HEADER_BYTES {
                    respond(&mut stream, 413);
                    return;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut body = raw[header_end + 4..].to_vec();

    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        respond(&mut stream, 400);
        return;
    };
    if method != "POST" {
        respond(&mut stream, 405);
        return;
    }
    let path = path.split('?').next().unwrap_or(path);
    let Some((provider, _)) = webhook_paths(cfg).into_iter().find(|(_, p)| p == path) else {
        respond(&mut stream, 404);
        return;
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            headers.push((name, value));
        }
    }
    if content_length > MAX_BODY_BYTES {
        respond(&mut stream, 413);
        return;
    }
    while body.len() < content_length {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                body.extend_from_slice(&buf[..n]);
                if body.len() > MAX_BODY_BYTES {
                    respond(&mut stream, 413);
                    return;
                }
            }
        }
    }
    body.truncate(content_length);
    let body = String::from_utf8_lossy(&body).into_owned();
    let header = |name: &str| -> String {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };

    let event = match provider {
        Provider::Midtrans => parse_midtrans_webhook(&body, &cfg.midtrans_server_key),
        Provider::Xendit => parse_xendit_webhook(
            &body,
            &header("x-callback-token"),
            &cfg.xendit_callback_token,
        ),
        Provider::PayPal => verify_paypal_webhook(cfg, &headers, &body, &RealHttp)
            .and_then(|()| parse_paypal_webhook(&body)),
        Provider::Stripe => verify_stripe_signature(
            &body,
            &header("stripe-signature"),
            &cfg.stripe_webhook_secret,
            now_epoch(),
        )
        .and_then(|()| parse_stripe_webhook(&body)),
        Provider::NowPayments => {
            if verify_nowpayments_signature(
                &body,
                &header("x-nowpayments-sig"),
                &cfg.nowpayments_ipn_secret,
            ) {
                parse_nowpayments_webhook(&body)
            } else {
                Err("bad signature".to_string())
            }
        }
    };
    match event {
        Ok(ev) => {
            on_event(ev);
            respond(&mut stream, 200);
        }
        Err(_) => respond(&mut stream, 401),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    // Fixture asli samp-qris/tests/fixtures (dipangkas seperlunya,
    // signature Midtrans asli untuk kunci test di bawah).
    const MIDTRANS_SETTLEMENT: &str = r#"{
      "transaction_status": "settlement",
      "transaction_id": "0d8178e1-c6c7-4ab4-81a6-893be9d924ab",
      "status_code": "200",
      "signature_key": "d7719a35d2eb10c09f43cc6464b4a3fc1b757f052fcebcb8e95f3522229636ca7d35d2731e58507e518a16b5ace5d372807a41a23f7cc67b2048ea5a5fbdd26c",
      "payment_type": "qris",
      "order_id": "QRIS-TEST-0001",
      "gross_amount": "10000.00",
      "currency": "IDR"
    }"#;
    const MIDTRANS_EXPIRE: &str = r#"{
      "transaction_status": "expire",
      "transaction_id": "0d8178e1-c6c7-4ab4-81a6-893be9d924ab",
      "status_code": "202",
      "signature_key": "7bb79b03b8cca5faad8dcc196a691b05dcbc66d50aecc844ee25cbca8e89679d03e30800ff5e075ae1f532c08d6777290a1cc9f9b12f9dad5a9d076824763686",
      "order_id": "QRIS-TEST-0001",
      "gross_amount": "10000.00"
    }"#;
    const XENDIT_SUCCEEDED: &str = r#"{
      "event": "payment.capture",
      "data": {
        "payment_id": "py-66666666-7777-4888-8999-aaaaaaaaaaaa",
        "reference_id": "samp-qris-test-0001",
        "payment_request_id": "pr-11111111-2222-4333-8444-555555555555",
        "currency": "IDR",
        "request_amount": 10000,
        "status": "SUCCEEDED"
      }
    }"#;
    const STRIPE_COMPLETED: &str = r#"{
      "id": "evt_1QaBcDeFgHiJkLmNoPqRsTuV",
      "type": "checkout.session.completed",
      "data": {"object": {
        "id": "cs_test_a1B2c3",
        "amount_total": 1050,
        "client_reference_id": "QRIS-TEST-STRIPE-0001",
        "currency": "usd",
        "metadata": {"order_id": "QRIS-TEST-STRIPE-0001"},
        "payment_intent": "pi_3QaBcDeFgHiJkLmNoPqRsTuV",
        "payment_status": "paid",
        "status": "complete"
      }}
    }"#;
    const STRIPE_REFUNDED: &str = r#"{
      "id": "evt_1QaBcDeFgHiJkLmNoPqRsTuX",
      "type": "charge.refunded",
      "data": {"object": {
        "id": "ch_3QaBcDeFgHiJkLmNoPqRsTuV",
        "amount": 1050,
        "amount_refunded": 1050,
        "metadata": {"order_id": "QRIS-TEST-STRIPE-0001"},
        "payment_intent": "pi_3QaBcDeFgHiJkLmNoPqRsTuV"
      }}
    }"#;
    const NOWPAYMENTS_IPN: &str = r#"{
      "actually_paid": 0.00012345,
      "actually_paid_at_fiat": 10.5,
      "fee": {"currency": "btc", "depositFee": 1.23e-06, "serviceFee": 6.2e-07, "withdrawalFee": 1e-05},
      "order_id": "QRIS-TEST-NOWPAYMENTS-0001",
      "outcome_amount": 10.42,
      "pay_amount": 0.00012345,
      "pay_currency": "btc",
      "payment_id": 5745454081,
      "payment_status": "finished",
      "price_amount": 10.5,
      "price_currency": "usd"
    }"#;
    const PAYPAL_APPROVED: &str = r#"{
      "id": "WH-2WR32451HC0233532-4YM959094A4828425",
      "event_type": "CHECKOUT.ORDER.APPROVED",
      "resource": {
        "id": "5O190127TN364715T",
        "status": "APPROVED",
        "purchase_units": [{
          "amount": {"currency_code": "USD", "value": "10.50"},
          "reference_id": "PAY-20261224-0001"
        }]
      }
    }"#;
    const PAYPAL_CAPTURE_COMPLETED: &str = r#"{
      "id": "WH-COC11055RA711503B-4YM959094A4828426",
      "event_type": "PAYMENT.CAPTURE.COMPLETED",
      "resource": {
        "id": "2GG279541U471931P",
        "amount": {"currency_code": "USD", "value": "10.50"},
        "status": "COMPLETED",
        "supplementary_data": {"related_ids": {"order_id": "5O190127TN364715T"}}
      }
    }"#;

    #[test]
    fn midtrans_fixture_valid_and_tamper_rejected() {
        let ev = parse_midtrans_webhook(MIDTRANS_SETTLEMENT, "SB-Mid-server-testkey").unwrap();
        assert_eq!(ev.provider, Provider::Midtrans);
        assert_eq!(ev.order_id, "QRIS-TEST-0001");
        assert_eq!(ev.status, Status::Paid);
        assert_eq!(ev.amount_minor, Some(10000));
        assert_eq!(ev.provider_ref, "0d8178e1-c6c7-4ab4-81a6-893be9d924ab");
        let ev = parse_midtrans_webhook(MIDTRANS_EXPIRE, "SB-Mid-server-testkey").unwrap();
        assert_eq!(ev.status, Status::Expired);
        // Tamper jumlah / kunci salah / field hilang semua ditolak.
        let tampered = MIDTRANS_SETTLEMENT.replace("10000.00", "99999.00");
        assert!(parse_midtrans_webhook(&tampered, "SB-Mid-server-testkey").is_err());
        assert!(parse_midtrans_webhook(MIDTRANS_SETTLEMENT, "SB-Mid-server-wrong").is_err());
        assert!(parse_midtrans_webhook("{\"order_id\":\"x\"}", "k").is_err());
    }

    #[test]
    fn xendit_fixture_and_token() {
        let ev = parse_xendit_webhook(
            XENDIT_SUCCEEDED,
            "test-callback-token",
            "test-callback-token",
        )
        .unwrap();
        assert_eq!(ev.status, Status::Paid);
        assert_eq!(ev.order_id, "samp-qris-test-0001");
        assert_eq!(ev.amount_minor, Some(10000));
        assert_eq!(ev.provider_ref, "pr-11111111-2222-4333-8444-555555555555");
        assert!(parse_xendit_webhook(XENDIT_SUCCEEDED, "nope", "test-callback-token").is_err());
        assert!(parse_xendit_webhook(XENDIT_SUCCEEDED, "", "").is_err());
    }

    #[test]
    fn stripe_signature_and_parse() {
        let now = 1_700_000_000i64;
        let sig = format!(
            "t={now},v1={}",
            hmac_sha256_hex(
                b"whsec_test",
                format!("{now}.{STRIPE_COMPLETED}").as_bytes()
            )
        );
        assert!(verify_stripe_signature(STRIPE_COMPLETED, &sig, "whsec_test", now).is_ok());
        assert!(verify_stripe_signature(STRIPE_COMPLETED, &sig, "whsec_wrong", now).is_err());
        assert!(verify_stripe_signature(STRIPE_COMPLETED, &sig, "whsec_test", now + 1000).is_err());
        let tampered = STRIPE_COMPLETED.replace("1050", "9999");
        assert!(verify_stripe_signature(&tampered, &sig, "whsec_test", now).is_err());
        assert!(verify_stripe_signature(STRIPE_COMPLETED, "", "whsec_test", now).is_err());

        let ev = parse_stripe_webhook(STRIPE_COMPLETED).unwrap();
        assert_eq!(ev.status, Status::Paid);
        assert_eq!(ev.order_id, "QRIS-TEST-STRIPE-0001");
        assert_eq!(ev.amount_minor, Some(1050));
        assert_eq!(ev.capture_id, "pi_3QaBcDeFgHiJkLmNoPqRsTuV");
        let ev = parse_stripe_webhook(STRIPE_REFUNDED).unwrap();
        assert_eq!(ev.status, Status::Refunded);
        assert_eq!(ev.amount_minor, Some(1050));
        // Tipe tak dikenal: ack-able Status::None, bukan error.
        let ev = parse_stripe_webhook(
            r#"{"id":"evt_x","type":"customer.created","data":{"object":{"id":"cus_1"}}}"#,
        )
        .unwrap();
        assert_eq!(ev.status, Status::None);
    }

    #[test]
    fn nowpayments_signature_sorted_json_and_parse() {
        // Signature dihitung atas JSON terurut kunci; urutan body
        // mentah tidak penting, isi yang diubah harus gagal.
        let j: Value = serde_json::from_str(NOWPAYMENTS_IPN).unwrap();
        let mut canonical = String::new();
        append_sorted_json(&j, &mut canonical, false);
        // Float gaya JS: 1.23e-6 -> 0.00000123, 10.5 tetap, 10.42 tetap.
        assert!(
            canonical.contains("\"depositFee\":0.00000123"),
            "{canonical}"
        );
        assert!(canonical.contains("\"price_amount\":10.5"), "{canonical}");
        assert!(
            canonical.starts_with("{\"actually_paid\":0.00012345,"),
            "{canonical}"
        );
        let sig = hmac_sha512_hex(b"ipn-test-secret", canonical.as_bytes());
        assert!(verify_nowpayments_signature(
            NOWPAYMENTS_IPN,
            &sig,
            "ipn-test-secret"
        ));
        assert!(!verify_nowpayments_signature(
            NOWPAYMENTS_IPN,
            &sig,
            "wrong-secret"
        ));
        let tampered = NOWPAYMENTS_IPN.replace("\"finished\"", "\"waiting\"");
        assert!(!verify_nowpayments_signature(
            &tampered,
            &sig,
            "ipn-test-secret"
        ));
        assert!(!verify_nowpayments_signature(
            NOWPAYMENTS_IPN,
            "00",
            "ipn-test-secret"
        ));
        assert!(!verify_nowpayments_signature(NOWPAYMENTS_IPN, &sig, ""));

        let ev = parse_nowpayments_webhook(NOWPAYMENTS_IPN).unwrap();
        assert_eq!(ev.status, Status::Paid);
        assert_eq!(ev.order_id, "QRIS-TEST-NOWPAYMENTS-0001");
        assert_eq!(ev.provider_ref, "5745454081");
        assert_eq!(ev.amount_minor, Some(1050));
    }

    #[test]
    fn paypal_parse_and_verify_body() {
        let ev = parse_paypal_webhook(PAYPAL_APPROVED).unwrap();
        assert_eq!(ev.status, Status::Pending);
        assert!(ev.needs_capture);
        assert_eq!(ev.order_id, "PAY-20261224-0001");
        assert_eq!(ev.provider_ref, "5O190127TN364715T");
        assert_eq!(ev.amount_minor, Some(1050));

        let ev = parse_paypal_webhook(PAYPAL_CAPTURE_COMPLETED).unwrap();
        assert_eq!(ev.status, Status::Paid);
        assert_eq!(ev.provider_ref, "5O190127TN364715T");
        assert_eq!(ev.capture_id, "2GG279541U471931P");
        assert_eq!(ev.amount_minor, Some(1050));

        // Body verify menyematkan event mentah verbatim.
        let vb = build_paypal_verify_body(
            "SHA256withRSA",
            "https://api-m.sandbox.paypal.com/certs/CERT-1",
            "tid-1",
            "sig-1",
            "2026-12-24T11:31:05Z",
            "WH-TEST",
            "{\"id\":\"WH-1\"}",
        );
        assert!(vb.contains("\"webhook_event\":{\"id\":\"WH-1\"}"), "{vb}");
        assert!(vb.contains("\"webhook_id\":\"WH-TEST\""));
        assert_eq!(
            parse_paypal_verify_result("{\"verification_status\":\"SUCCESS\"}"),
            Ok(true)
        );
        assert_eq!(
            parse_paypal_verify_result("{\"verification_status\":\"FAILURE\"}"),
            Ok(false)
        );
        assert!(parse_paypal_verify_result("bukan json").is_err());
    }

    struct MockHttp {
        verify_status: &'static str,
    }
    impl Http for MockHttp {
        fn request(
            &self,
            _method: &str,
            url: &str,
            headers: &[(String, String)],
            body: &str,
        ) -> Result<(u16, String), String> {
            if url.ends_with("/v1/oauth2/token") {
                assert!(headers
                    .iter()
                    .any(|(n, v)| n == "Authorization" && v.starts_with("Basic ")));
                assert_eq!(body, "grant_type=client_credentials");
                return Ok((
                    200,
                    "{\"access_token\":\"tok-1\",\"expires_in\":3600}".into(),
                ));
            }
            assert!(url.ends_with("/v1/notifications/verify-webhook-signature"));
            assert!(headers
                .iter()
                .any(|(n, v)| n == "Authorization" && v == "Bearer tok-1"));
            assert!(body.contains("\"webhook_id\":\"WH-TEST\""));
            Ok((
                200,
                format!("{{\"verification_status\":\"{}\"}}", self.verify_status),
            ))
        }
    }

    #[test]
    fn paypal_verify_via_api_mock() {
        let cfg = Config {
            paypal_client_id: "cid".into(),
            paypal_client_secret: "secret".into(),
            paypal_webhook_id: "WH-TEST".into(),
            mock_base: "http://127.0.0.1:9".into(),
            ..Config::default()
        };
        let headers: Vec<(String, String)> = [
            ("paypal-auth-algo", "SHA256withRSA"),
            ("paypal-cert-url", "https://example.com/cert"),
            ("paypal-transmission-id", "tid"),
            ("paypal-transmission-sig", "sig"),
            ("paypal-transmission-time", "2026-12-24T11:31:05Z"),
        ]
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
        assert!(verify_paypal_webhook(
            &cfg,
            &headers,
            PAYPAL_APPROVED,
            &MockHttp {
                verify_status: "SUCCESS"
            }
        )
        .is_ok());
        assert!(verify_paypal_webhook(
            &cfg,
            &headers,
            PAYPAL_APPROVED,
            &MockHttp {
                verify_status: "FAILURE"
            }
        )
        .is_err());
        // Header hilang ditolak sebelum jaringan.
        assert!(verify_paypal_webhook(
            &cfg,
            &[],
            PAYPAL_APPROVED,
            &MockHttp {
                verify_status: "SUCCESS"
            }
        )
        .is_err());
    }

    fn raw_http(port: u16, request: &str) -> String {
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        sock.write_all(request.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = sock.read_to_string(&mut resp);
        resp
    }

    #[test]
    fn listener_routes_verifies_and_acks() {
        let cfg = Config {
            midtrans_server_key: "SB-Mid-server-testkey".into(),
            xendit_callback_token: "test-callback-token".into(),
            webhook_bind: "127.0.0.1".into(),
            webhook_port: 0,
            ..Config::default()
        };
        let (listener, port) = bind_webhook_server(&cfg).unwrap();
        assert!(port != 0);
        let (tx, rx) = mpsc::channel::<WebhookEvent>();
        std::thread::spawn(move || {
            let _ = serve_webhook_listener(listener, cfg, move |ev| {
                let _ = tx.send(ev);
            });
        });

        // Midtrans valid -> 200 + callback.
        let resp = raw_http(
            port,
            &format!(
                "POST /qris/midtrans HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                MIDTRANS_SETTLEMENT.len(),
                MIDTRANS_SETTLEMENT
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("{\"ok\":true}"));
        let ev = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(ev.provider, Provider::Midtrans);
        assert_eq!(ev.status, Status::Paid);

        // Signature rusak -> 401, callback tidak dipanggil.
        let tampered = MIDTRANS_SETTLEMENT.replace("10000.00", "1.00");
        let resp = raw_http(
            port,
            &format!(
                "POST /qris/midtrans HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}",
                tampered.len(),
                tampered
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
        assert!(rx.try_recv().is_err());

        // Xendit token benar -> 200; token salah -> 401.
        let resp = raw_http(
            port,
            &format!(
                "POST /qris/xendit HTTP/1.1\r\nHost: x\r\nx-callback-token: test-callback-token\r\n\
                 Content-Length: {}\r\n\r\n{}",
                XENDIT_SUCCEEDED.len(),
                XENDIT_SUCCEEDED
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        let ev = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(ev.provider, Provider::Xendit);
        let resp = raw_http(
            port,
            &format!(
                "POST /qris/xendit HTTP/1.1\r\nHost: x\r\nx-callback-token: salah\r\n\
                 Content-Length: {}\r\n\r\n{}",
                XENDIT_SUCCEEDED.len(),
                XENDIT_SUCCEEDED
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");

        // Path tak dikenal -> 404; bukan POST -> 405.
        let resp = raw_http(
            port,
            "POST /tidak/ada HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
        let resp = raw_http(port, "GET /qris/midtrans HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 405"), "{resp}");
    }
}
