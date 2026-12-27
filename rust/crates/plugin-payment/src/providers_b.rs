//! Provider slice B: PayPal Orders v2, Stripe Checkout, NOWPayments.
//! Port dari samp-qris src/paypal.cpp + src/stripe_nowpayments.cpp
//! (perilaku cancel/refund lokal dari src/manager.cpp). Webhook
//! verify/parse bukan slice ini.
//!
//! Catatan adaptasi kontrak types.rs (tidak ada field capture_id /
//! order_id di status/refund): StatusUpdate.provider_ref membawa id
//! refund (PayPal capture id, Stripe payment_intent) bila provider
//! sudah memberikannya, selain itu provider_ref masukan. PayPal
//! capture/refund PayPal-Request-Id dan Stripe refund Idempotency-Key
//! diturunkan dari provider_ref/capture_id, bukan order_id.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::{json, Value};

use crate::types::{Config, CreateRequest, Created, Http, ProviderResult, Status, StatusUpdate};

// PAY_INSTR_* (payment.inc / InstructionType qris_core.hpp).
const INSTR_REDIRECT_URL: i32 = 5;
const INSTR_CRYPTO_ADDRESS: i32 = 8;

// ---------- helper bersama (qris_core.hpp) ----------

fn currency_exponent(cur: &str) -> i32 {
    match cur {
        "IDR" | "JPY" | "KRW" | "VND" | "CLP" => 0,
        "USD" | "EUR" | "GBP" | "SGD" | "MYR" | "AUD" | "PHP" | "THB" | "INR" | "BRL" | "MXN"
        | "CAD" | "NZD" | "HKD" | "TWD" | "CNY" | "PLN" | "SEK" | "NOK" | "DKK" | "CHF" | "ZAR"
        | "AED" | "SAR" | "TRY" | "RUB" | "UAH" | "CZK" | "HUF" => 2,
        "KWD" | "BHD" | "OMR" => 3,
        _ => -1,
    }
}

/// Minor -> desimal major ("10000" IDR, "10.50" USD); mata uang tak
/// dikenal dianggap eksponen 2, persis FormatMinor asli.
fn format_minor(minor: i64, cur: &str) -> String {
    let exp = currency_exponent(cur);
    let exp = if exp < 0 { 2 } else { exp as usize };
    let neg = minor < 0;
    let mut digits = minor.unsigned_abs().to_string();
    if exp == 0 {
        return if neg { format!("-{digits}") } else { digits };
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

/// Desimal -> minor; menolak presisi berlebih, persis ParseMinor asli.
fn parse_minor(s: &str, cur: &str) -> Option<i64> {
    let exp = currency_exponent(cur);
    if exp < 0 || s.is_empty() {
        return None;
    }
    let exp = exp as usize;
    let (whole, frac) = match s.find('.') {
        Some(dot) => (&s[..dot], &s[dot + 1..]),
        None => (s, ""),
    };
    if whole.is_empty() || frac.len() > exp {
        return None;
    }
    if !whole.bytes().all(|c| c.is_ascii_digit()) || !frac.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    format!("{whole}{frac}{}", "0".repeat(exp - frac.len()))
        .parse()
        .ok()
}

fn base_url(cfg: &Config, default: &str) -> String {
    let mock = cfg.mock_base.trim_end_matches('/');
    if mock.is_empty() {
        default.to_string()
    } else {
        mock.to_string()
    }
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Percent-encode form/path persis UrlEncode asli: kunci form menjaga
/// kurung siku Stripe, nilai menjaga {CHECKOUT_SESSION_ID}.
fn url_encode(s: &str, is_key: bool) -> String {
    let mut out = String::new();
    for c in s.bytes() {
        let unreserved = c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~');
        let keep = unreserved
            || (is_key && matches!(c, b'[' | b']'))
            || (!is_key && matches!(c, b'{' | b'}'));
        if keep {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

fn build_form(fields: &[(String, String)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k, true), url_encode(v, false)))
        .collect::<Vec<_>>()
        .join("&")
}

// ---------- helper JSON ----------

fn jstr(j: &Value, key: &str) -> String {
    j.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Integer yang bisa datang sebagai number/string; -1 bila absen.
fn jint(j: &Value, key: &str) -> i64 {
    match j.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|v| v as i64))
            .or_else(|| n.as_f64().map(|v| v as i64))
            .unwrap_or(-1),
        Some(Value::String(s)) => s.parse().unwrap_or(-1),
        _ => -1,
    }
}

/// Id string/number/objek-terexpand {id} (payment_id NOWPayments,
/// payment_intent Stripe).
fn jid(j: &Value, key: &str) -> String {
    match j.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(|v| v.to_string())
            .or_else(|| n.as_u64().map(|v| v.to_string()))
            .unwrap_or_default(),
        Some(v @ Value::Object(_)) => jstr(v, "id"),
        _ => String::new(),
    }
}

/// Teks desimal field number/string; nol ekor fraksi dibuang supaya
/// 10.0 -> "10" seperti JSON.stringify di asli (penting untuk IDR).
fn jdecimal(j: &Value, key: &str) -> String {
    let raw = match j.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return String::new(),
    };
    if raw.contains('.') && !raw.contains(['e', 'E']) {
        raw.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        raw
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

// ============================ PayPal ============================

fn paypal_base(cfg: &Config) -> String {
    base_url(
        cfg,
        if cfg.paypal_production {
            "https://api-m.paypal.com"
        } else {
            "https://api-m.sandbox.paypal.com"
        },
    )
}

/// {name, message, details:[{issue, description}]} / OAuth
/// {error, error_description}, persis ErrorFromBody asli.
fn paypal_error(body: &str, http_status: u16) -> String {
    if let Ok(j) = serde_json::from_str::<Value>(body) {
        let mut msg = jstr(&j, "message");
        let mut name = jstr(&j, "name");
        let mut detail = String::new();
        if let Some(d) = j
            .get("details")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            detail = jstr(d, "issue");
            let desc = jstr(d, "description");
            if !desc.is_empty() {
                if !detail.is_empty() {
                    detail.push_str(": ");
                }
                detail.push_str(&desc);
            }
        }
        if msg.is_empty() {
            msg = jstr(&j, "error_description");
        }
        if name.is_empty() {
            name = jstr(&j, "error");
        }
        let mut out = name;
        if !msg.is_empty() {
            if !out.is_empty() {
                out.push_str(": ");
            }
            out.push_str(&msg);
        }
        if !detail.is_empty() {
            if out.is_empty() {
                out = detail;
            } else {
                out.push_str(&format!(" ({detail})"));
            }
        }
        if !out.is_empty() {
            return format!("{out} [paypal HTTP {http_status}]");
        }
    }
    format!("paypal HTTP {http_status}")
}

fn paypal_has_issue(body: &str, issue: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|j| j.get("details").and_then(Value::as_array).cloned())
        .map(|details| details.iter().any(|d| jstr(d, "issue") == issue))
        .unwrap_or(false)
}

struct TokenCache {
    key: String,
    token: String,
    expires_at: i64,
}

static PAYPAL_TOKEN: Mutex<Option<TokenCache>> = Mutex::new(None);

fn paypal_token(cfg: &Config, http: &dyn Http, force_refresh: bool) -> ProviderResult<String> {
    if cfg.paypal_client_id.is_empty() || cfg.paypal_client_secret.is_empty() {
        return Err("paypal client id/secret not configured".to_string());
    }
    let base = paypal_base(cfg);
    let key = format!("{base}|{}", cfg.paypal_client_id);
    let mut cache = PAYPAL_TOKEN.lock().unwrap_or_else(|e| e.into_inner());
    if !force_refresh {
        if let Some(c) = cache.as_ref() {
            if c.key == key && !c.token.is_empty() && now_epoch() < c.expires_at {
                return Ok(c.token.clone());
            }
        }
    }
    let basic = base64::engine::general_purpose::STANDARD.encode(format!(
        "{}:{}",
        cfg.paypal_client_id, cfg.paypal_client_secret
    ));
    let headers = vec![
        ("Authorization".to_string(), format!("Basic {basic}")),
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    let (status, body) = http
        .request(
            "POST",
            &format!("{base}/v1/oauth2/token"),
            &headers,
            "grant_type=client_credentials",
        )
        .map_err(|e| format!("paypal oauth transport: {e}"))?;
    if !(200..300).contains(&status) {
        return Err(paypal_error(&body, status));
    }
    let j: Value = serde_json::from_str(&body).map_err(|e| format!("paypal oauth parse: {e}"))?;
    let token = jstr(&j, "access_token");
    if token.is_empty() {
        return Err("paypal oauth response missing access_token".to_string());
    }
    let expires_in = jint(&j, "expires_in");
    // Refresh 60 detik sebelum kedaluwarsa nominal; jangan cache mati.
    let ttl = if expires_in > 60 { expires_in - 60 } else { 0 };
    *cache = Some(TokenCache {
        key,
        token: token.clone(),
        expires_at: now_epoch() + ttl,
    });
    Ok(token)
}

/// Request terautentikasi; 401 -> refresh token sekali lalu ulangi.
fn paypal_request(
    cfg: &Config,
    http: &dyn Http,
    method: &str,
    path: &str,
    extra: &[(String, String)],
    body: &str,
) -> ProviderResult<(u16, String)> {
    for attempt in 0..2 {
        let token = paypal_token(cfg, http, attempt > 0)?;
        let mut headers = vec![
            ("Authorization".to_string(), format!("Bearer {token}")),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        headers.extend(extra.iter().cloned());
        let resp = http
            .request(
                method,
                &format!("{}{path}", paypal_base(cfg)),
                &headers,
                body,
            )
            .map_err(|e| format!("paypal transport: {e}"))?;
        if resp.0 == 401 && attempt == 0 {
            continue;
        }
        return Ok(resp);
    }
    unreachable!()
}

fn paypal_ok(resp: (u16, String)) -> ProviderResult<String> {
    if (200..300).contains(&resp.0) {
        Ok(resp.1)
    } else {
        Err(paypal_error(&resp.1, resp.0))
    }
}

pub fn paypal_create(
    cfg: &Config,
    http: &dyn Http,
    req: &CreateRequest,
) -> ProviderResult<Created> {
    let mut pu = json!({
        "reference_id": req.order_id,
        "amount": {
            "currency_code": req.currency,
            "value": format_minor(req.amount_minor, &req.currency),
        },
    });
    if !req.reference.is_empty() {
        pu["custom_id"] = json!(truncate_chars(&req.reference, 127));
    }
    if !req.description.is_empty() {
        pu["description"] = json!(truncate_chars(&req.description, 127));
    }
    let body = json!({
        "intent": "CAPTURE",
        "purchase_units": [pu],
        "payment_source": {"paypal": {"experience_context": {
            "return_url": cfg.checkout_success_url,
            "cancel_url": cfg.checkout_cancel_url,
            "user_action": "PAY_NOW",
            "shipping_preference": "NO_SHIPPING",
        }}},
    })
    .to_string();
    let extra = vec![
        ("PayPal-Request-Id".to_string(), req.order_id.clone()),
        ("Prefer".to_string(), "return=representation".to_string()),
    ];
    let resp = paypal_request(cfg, http, "POST", "/v2/checkout/orders", &extra, &body)?;
    let body = paypal_ok(resp)?;
    let j: Value = serde_json::from_str(&body).map_err(|e| format!("paypal order parse: {e}"))?;
    let provider_ref = jstr(&j, "id");
    let (mut approve_url, mut payer_action_url) = (String::new(), String::new());
    if let Some(links) = j.get("links").and_then(Value::as_array) {
        for link in links {
            match jstr(link, "rel").as_str() {
                "payer-action" => payer_action_url = jstr(link, "href"),
                "approve" => approve_url = jstr(link, "href"),
                _ => {}
            }
        }
    }
    // payment_source -> rel=payer-action; bentuk lama rel=approve.
    let checkout_url = if payer_action_url.is_empty() {
        approve_url
    } else {
        payer_action_url
    };
    if provider_ref.is_empty() || checkout_url.is_empty() {
        let err = paypal_error(&body, 0);
        if err == "paypal HTTP 0" {
            let status = jstr(&j, "status");
            return Err(format!(
                "paypal order missing id/approve link (status {})",
                if status.is_empty() {
                    "?".to_string()
                } else {
                    status
                }
            ));
        }
        return Err(err);
    }
    Ok(Created {
        order_id: req.order_id.clone(),
        instruction_type: INSTR_REDIRECT_URL,
        instruction_value: checkout_url.clone(),
        instruction_label: "PayPal".to_string(),
        checkout_url,
        provider_ref,
        ..Default::default()
    })
}

struct PayPalParsed {
    status: Status,
    needs_capture: bool,
    capture_id: String,
    amount_minor: i64,
}

fn parse_paypal_money(money: &Value) -> Option<i64> {
    let cur = jstr(money, "currency_code");
    let value = jstr(money, "value");
    if cur.is_empty() || value.is_empty() {
        return None;
    }
    parse_minor(&value, &cur)
}

fn parse_paypal_order_status(body: &str) -> ProviderResult<PayPalParsed> {
    let j: Value = serde_json::from_str(body).map_err(|e| format!("paypal status parse: {e}"))?;
    let status = jstr(&j, "status");
    let pu = j
        .get("purchase_units")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null);
    let capture = pu
        .get("payments")
        .and_then(|p| p.get("captures"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null);
    let capture_status = jstr(&capture, "status");
    // Uang capture menang (yang benar-benar berpindah), lalu amount PU.
    let amount_minor = capture
        .get("amount")
        .and_then(parse_paypal_money)
        .or_else(|| pu.get("amount").and_then(parse_paypal_money))
        .unwrap_or(-1);
    let (parsed_status, needs_capture) = if status == "VOIDED" {
        (Status::Cancelled, false)
    } else if capture_status == "COMPLETED" {
        (Status::Paid, false)
    } else if capture_status == "DECLINED" {
        (Status::Failed, false)
    } else if capture_status == "REFUNDED" || capture_status == "PARTIALLY_REFUNDED" {
        (Status::Refunded, false)
    } else if capture_status == "PENDING" {
        (Status::Pending, false)
    } else if status == "COMPLETED" {
        (Status::Paid, false)
    } else if status == "APPROVED" {
        (Status::Pending, true)
    } else if matches!(
        status.as_str(),
        "CREATED" | "PAYER_ACTION_REQUIRED" | "SAVED"
    ) {
        (Status::Pending, false)
    } else {
        let err = paypal_error(body, 0);
        if err == "paypal HTTP 0" {
            return Err(format!(
                "unknown paypal order status: {}",
                if status.is_empty() {
                    "(missing)".to_string()
                } else {
                    status
                }
            ));
        }
        return Err(err);
    };
    Ok(PayPalParsed {
        status: parsed_status,
        needs_capture,
        capture_id: jstr(&capture, "id"),
        amount_minor,
    })
}

fn paypal_status_update(parsed: PayPalParsed, fallback_ref: &str) -> StatusUpdate {
    StatusUpdate {
        status: parsed.status,
        paid_amount_minor: (parsed.amount_minor >= 0).then_some(parsed.amount_minor),
        provider_ref: if parsed.capture_id.is_empty() {
            fallback_ref.to_string()
        } else {
            parsed.capture_id
        },
    }
}

fn paypal_get_order(cfg: &Config, http: &dyn Http, provider_ref: &str) -> ProviderResult<String> {
    let path = format!("/v2/checkout/orders/{}", url_encode(provider_ref, false));
    paypal_ok(paypal_request(cfg, http, "GET", &path, &[], "")?)
}

pub fn paypal_status(
    cfg: &Config,
    http: &dyn Http,
    provider_ref: &str,
) -> ProviderResult<StatusUpdate> {
    if provider_ref.is_empty() {
        return Err("paypal order id (provider_ref) missing".to_string());
    }
    let parsed = parse_paypal_order_status(&paypal_get_order(cfg, http, provider_ref)?)?;
    if !parsed.needs_capture {
        return Ok(paypal_status_update(parsed, provider_ref));
    }
    // APPROVED -> capture otomatis seperti asli (MaybeCapture).
    let extra = vec![
        (
            "PayPal-Request-Id".to_string(),
            format!("{provider_ref}-capture"),
        ),
        ("Prefer".to_string(), "return=representation".to_string()),
    ];
    let path = format!(
        "/v2/checkout/orders/{}/capture",
        url_encode(provider_ref, false)
    );
    let (status, body) = paypal_request(cfg, http, "POST", &path, &extra, "{}")?;
    if (200..300).contains(&status) {
        let captured = parse_paypal_order_status(&body)?;
        return Ok(paypal_status_update(captured, provider_ref));
    }
    // Sudah ter-capture (webhook + poll balapan): laporkan state asli.
    if paypal_has_issue(&body, "ORDER_ALREADY_CAPTURED") {
        let current = parse_paypal_order_status(&paypal_get_order(cfg, http, provider_ref)?)?;
        return Ok(paypal_status_update(current, provider_ref));
    }
    Err(paypal_error(&body, status))
}

/// PayPal tidak punya cancel API: cancel lokal, order kedaluwarsa
/// sendiri tanpa dibayar (manager.cpp asli).
pub fn paypal_cancel(_cfg: &Config, _http: &dyn Http, _provider_ref: &str) -> ProviderResult<()> {
    Ok(())
}

pub fn paypal_refund(
    cfg: &Config,
    http: &dyn Http,
    capture_id: &str,
    amount_minor: i64,
    currency: &str,
) -> ProviderResult<()> {
    if capture_id.is_empty() {
        return Err("paypal capture id missing (cannot refund)".to_string());
    }
    // Body kosong = refund penuh.
    let body = if amount_minor > 0 {
        json!({"amount": {
            "value": format_minor(amount_minor, currency),
            "currency_code": currency,
        }})
        .to_string()
    } else {
        "{}".to_string()
    };
    let extra = vec![
        (
            "PayPal-Request-Id".to_string(),
            format!("{capture_id}-refund-{amount_minor}"),
        ),
        ("Prefer".to_string(), "return=representation".to_string()),
    ];
    let path = format!(
        "/v2/payments/captures/{}/refund",
        url_encode(capture_id, false)
    );
    paypal_ok(paypal_request(cfg, http, "POST", &path, &extra, &body)?)?;
    Ok(())
}

// ============================ Stripe ============================

fn stripe_base(cfg: &Config) -> String {
    base_url(cfg, "https://api.stripe.com")
}

fn stripe_error(body: &str, http_status: u16) -> String {
    if let Ok(j) = serde_json::from_str::<Value>(body) {
        if let Some(err) = j.get("error").filter(|e| e.is_object()) {
            let msg = jstr(err, "message");
            let code = jstr(err, "code");
            if !msg.is_empty() {
                return if code.is_empty() {
                    msg
                } else {
                    format!("{msg} ({code})")
                };
            }
            if !code.is_empty() {
                return code;
            }
        }
        let msg = jstr(&j, "message");
        if !msg.is_empty() {
            return msg;
        }
    }
    format!("stripe HTTP {http_status}")
}

fn stripe_headers(cfg: &Config, idempotency_key: &str) -> Vec<(String, String)> {
    let mut h = vec![
        (
            "Authorization".to_string(),
            format!("Bearer {}", cfg.stripe_secret_key),
        ),
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    if !idempotency_key.is_empty() {
        h.push(("Idempotency-Key".to_string(), idempotency_key.to_string()));
    }
    h
}

fn stripe_require_key(cfg: &Config) -> ProviderResult<()> {
    if cfg.stripe_secret_key.is_empty() {
        Err("stripe secret key not configured".to_string())
    } else {
        Ok(())
    }
}

pub fn stripe_create(
    cfg: &Config,
    http: &dyn Http,
    req: &CreateRequest,
) -> ProviderResult<Created> {
    stripe_require_key(cfg)?;
    if req.amount_minor <= 0 {
        return Err("stripe amount must be positive".to_string());
    }
    let currency = req.currency.trim().to_ascii_uppercase();
    if currency_exponent(&currency) < 0 {
        return Err(format!("unsupported currency: {}", req.currency));
    }
    if req.order_id.is_empty() {
        return Err("stripe order_id is empty".to_string());
    }
    let mut success_url = cfg.checkout_success_url.clone();
    let cancel_url = cfg.checkout_cancel_url.clone();
    if success_url.is_empty() || cancel_url.is_empty() {
        return Err("stripe success/cancel url not configured".to_string());
    }
    if !success_url.contains("{CHECKOUT_SESSION_ID}") {
        success_url.push(if success_url.contains('?') { '&' } else { '?' });
        success_url.push_str("session_id={CHECKOUT_SESSION_ID}");
    }
    let product_name = if !req.description.is_empty() {
        &req.description
    } else if !req.reference.is_empty() {
        &req.reference
    } else {
        &req.order_id
    };
    let mut f: Vec<(String, String)> = vec![
        ("mode".into(), "payment".into()),
        ("success_url".into(), success_url),
        ("cancel_url".into(), cancel_url),
        // Stripe mewajibkan expires_at >= 30 menit; pin 1 jam seperti asli.
        ("expires_at".into(), (now_epoch() + 3600).to_string()),
        ("client_reference_id".into(), req.order_id.clone()),
    ];
    if !req.customer_email.is_empty() {
        f.push(("customer_email".into(), req.customer_email.clone()));
    }
    // Hanya pin metode bila dikonfigurasi; kosong = default dashboard.
    let mut idx = 0;
    for item in cfg.stripe_payment_method_types.split(',') {
        let item = item.trim().to_ascii_lowercase();
        if !item.is_empty() {
            f.push((format!("payment_method_types[{idx}]"), item));
            idx += 1;
        }
    }
    f.push(("line_items[0][quantity]".into(), "1".into()));
    f.push((
        "line_items[0][price_data][currency]".into(),
        currency.to_ascii_lowercase(),
    ));
    // unit_amount sudah minor (zero-decimal IDR/JPY lolos apa adanya).
    f.push((
        "line_items[0][price_data][unit_amount]".into(),
        req.amount_minor.to_string(),
    ));
    f.push((
        "line_items[0][price_data][product_data][name]".into(),
        product_name.clone(),
    ));
    f.push(("metadata[order_id]".into(), req.order_id.clone()));
    if !req.reference.is_empty() {
        f.push(("metadata[reference]".into(), req.reference.clone()));
    }
    f.push((
        "payment_intent_data[metadata][order_id]".into(),
        req.order_id.clone(),
    ));
    if !req.reference.is_empty() {
        f.push((
            "payment_intent_data[metadata][reference]".into(),
            req.reference.clone(),
        ));
    }
    let (_status, body) = http.request(
        "POST",
        &format!("{}/v1/checkout/sessions", stripe_base(cfg)),
        &stripe_headers(cfg, &req.order_id),
        &build_form(&f),
    )?;
    let j: Value = serde_json::from_str(&body).map_err(|e| format!("stripe parse: {e}"))?;
    if j.get("error").is_some() {
        return Err(stripe_error(&body, 0));
    }
    let provider_ref = jstr(&j, "id");
    let checkout_url = jstr(&j, "url");
    if provider_ref.is_empty() || checkout_url.is_empty() {
        return Err("stripe session missing id/url".to_string());
    }
    Ok(Created {
        order_id: req.order_id.clone(),
        instruction_type: INSTR_REDIRECT_URL,
        instruction_value: checkout_url.clone(),
        instruction_label: "Stripe".to_string(),
        checkout_url,
        provider_ref,
        ..Default::default()
    })
}

pub fn stripe_status(
    cfg: &Config,
    http: &dyn Http,
    provider_ref: &str,
) -> ProviderResult<StatusUpdate> {
    stripe_require_key(cfg)?;
    if provider_ref.is_empty() {
        return Err("stripe session id (provider_ref) is empty".to_string());
    }
    let (_status, body) = http.request(
        "GET",
        &format!(
            "{}/v1/checkout/sessions/{}",
            stripe_base(cfg),
            url_encode(provider_ref, false)
        ),
        &stripe_headers(cfg, ""),
        "",
    )?;
    let j: Value = serde_json::from_str(&body).map_err(|e| format!("stripe parse: {e}"))?;
    if j.get("error").is_some() {
        return Err(stripe_error(&body, 0));
    }
    let status = jstr(&j, "status");
    let payment_status = jstr(&j, "payment_status");
    let parsed = if payment_status == "paid" {
        Status::Paid
    } else if status == "expired" {
        Status::Expired
    } else if status == "open" || status == "complete" {
        Status::Pending // complete+unpaid = metode async masih settling
    } else {
        return Err(format!(
            "unknown stripe session status: {status}/{payment_status}"
        ));
    };
    let amount = jint(&j, "amount_total");
    let payment_intent = jid(&j, "payment_intent");
    Ok(StatusUpdate {
        status: parsed,
        paid_amount_minor: (amount >= 0).then_some(amount),
        provider_ref: if payment_intent.is_empty() {
            provider_ref.to_string()
        } else {
            payment_intent
        },
    })
}

pub fn stripe_cancel(cfg: &Config, http: &dyn Http, provider_ref: &str) -> ProviderResult<()> {
    stripe_require_key(cfg)?;
    if provider_ref.is_empty() {
        return Err("stripe session id (provider_ref) is empty".to_string());
    }
    let (status, body) = http.request(
        "POST",
        &format!(
            "{}/v1/checkout/sessions/{}/expire",
            stripe_base(cfg),
            url_encode(provider_ref, false)
        ),
        &stripe_headers(cfg, ""),
        "",
    )?;
    if !(200..300).contains(&status) {
        return Err(stripe_error(&body, status));
    }
    Ok(())
}

/// capture_id = payment_intent; amount minor langsung (currency tak
/// dipakai Stripe, dipertahankan demi keseragaman tanda tangan).
pub fn stripe_refund(
    cfg: &Config,
    http: &dyn Http,
    capture_id: &str,
    amount_minor: i64,
    _currency: &str,
) -> ProviderResult<()> {
    stripe_require_key(cfg)?;
    if amount_minor < 0 {
        return Err("stripe refund amount is negative".to_string());
    }
    if capture_id.is_empty() {
        return Err("stripe payment_intent (capture_id) unknown; poll status first".to_string());
    }
    let mut f = vec![("payment_intent".to_string(), capture_id.to_string())];
    if amount_minor > 0 {
        f.push(("amount".to_string(), amount_minor.to_string()));
    }
    let idempotency = format!("{capture_id}-refund-{amount_minor}");
    let (status, body) = http.request(
        "POST",
        &format!("{}/v1/refunds", stripe_base(cfg)),
        &stripe_headers(cfg, &idempotency),
        &build_form(&f),
    )?;
    if !(200..300).contains(&status) {
        return Err(stripe_error(&body, status));
    }
    // 2xx tak terparse dianggap diterima; webhook/polling merekonsiliasi.
    if let Ok(j) = serde_json::from_str::<Value>(&body) {
        let s = jstr(&j, "status");
        if s == "failed" || s == "canceled" {
            return Err(format!("stripe refund {s}"));
        }
    }
    Ok(())
}

// ========================== NOWPayments ==========================

fn nowpayments_base(cfg: &Config) -> String {
    base_url(cfg, "https://api.nowpayments.io")
}

fn nowpayments_error(body: &str, http_status: u16) -> String {
    if let Ok(j) = serde_json::from_str::<Value>(body) {
        let msg = jstr(&j, "message");
        let code = jstr(&j, "code");
        if !msg.is_empty() {
            return if code.is_empty() {
                msg
            } else {
                format!("{msg} ({code})")
            };
        }
        if !code.is_empty() {
            return code;
        }
    }
    format!("nowpayments HTTP {http_status}")
}

fn nowpayments_headers(cfg: &Config) -> Vec<(String, String)> {
    vec![
        ("x-api-key".to_string(), cfg.nowpayments_api_key.clone()),
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Accept".to_string(), "application/json".to_string()),
    ]
}

fn nowpayments_require_key(cfg: &Config) -> ProviderResult<()> {
    if cfg.nowpayments_api_key.is_empty() {
        Err("nowpayments api key not configured".to_string())
    } else {
        Ok(())
    }
}

pub fn nowpayments_create(
    cfg: &Config,
    http: &dyn Http,
    req: &CreateRequest,
) -> ProviderResult<Created> {
    nowpayments_require_key(cfg)?;
    if req.amount_minor <= 0 {
        return Err("nowpayments amount must be positive".to_string());
    }
    let currency = req.currency.trim().to_ascii_uppercase();
    if currency_exponent(&currency) < 0 {
        return Err(format!("unsupported currency: {}", req.currency));
    }
    // price_amount angka JSON major (10.5 USD, 10000 IDR).
    let price: Value =
        serde_json::from_str(&format_minor(req.amount_minor, &currency)).unwrap_or(json!(0));
    let mut body = json!({
        "price_amount": price,
        "price_currency": currency.to_ascii_lowercase(),
    });
    let pay_currency = req.channel.trim().to_ascii_lowercase();
    if !pay_currency.is_empty() {
        body["pay_currency"] = json!(pay_currency);
    }
    if !req.order_id.is_empty() {
        body["order_id"] = json!(req.order_id);
    }
    let description = if req.description.is_empty() {
        &req.reference
    } else {
        &req.description
    };
    if !description.is_empty() {
        body["order_description"] = json!(description);
    }
    // ipn_callback_url sengaja absen seperti asli (tak ada config URL
    // publik); IPN diatur di dashboard, polling merekonsiliasi.
    let (_status, resp) = http.request(
        "POST",
        &format!("{}/v1/payment", nowpayments_base(cfg)),
        &nowpayments_headers(cfg),
        &body.to_string(),
    )?;
    let j: Value = serde_json::from_str(&resp).map_err(|e| format!("nowpayments parse: {e}"))?;
    if j.get("message").is_some() && jid(&j, "payment_id").is_empty() {
        return Err(nowpayments_error(&resp, 0));
    }
    let provider_ref = jid(&j, "payment_id");
    let pay_address = jstr(&j, "pay_address");
    let mut label = jstr(&j, "pay_currency").to_ascii_uppercase();
    let pay_amount = jdecimal(&j, "pay_amount");
    if !pay_amount.is_empty() {
        if !label.is_empty() {
            label.push(' ');
        }
        label.push_str(&pay_amount);
    }
    if provider_ref.is_empty() || pay_address.is_empty() {
        return Err("nowpayments create missing payment_id/pay_address".to_string());
    }
    Ok(Created {
        order_id: req.order_id.clone(),
        instruction_type: INSTR_CRYPTO_ADDRESS,
        instruction_value: pay_address,
        instruction_label: label,
        provider_ref,
        ..Default::default()
    })
}

pub fn nowpayments_status(
    cfg: &Config,
    http: &dyn Http,
    provider_ref: &str,
) -> ProviderResult<StatusUpdate> {
    nowpayments_require_key(cfg)?;
    if provider_ref.is_empty() {
        return Err("nowpayments payment id (provider_ref) is empty".to_string());
    }
    let (_status, body) = http.request(
        "GET",
        &format!(
            "{}/v1/payment/{}",
            nowpayments_base(cfg),
            url_encode(provider_ref, false)
        ),
        &nowpayments_headers(cfg),
        "",
    )?;
    let j: Value = serde_json::from_str(&body).map_err(|e| format!("nowpayments parse: {e}"))?;
    if j.get("message").is_some() && jstr(&j, "payment_status").is_empty() {
        return Err(nowpayments_error(&body, 0));
    }
    let payment_status = jstr(&j, "payment_status");
    let status = match payment_status.as_str() {
        "waiting" | "confirming" | "confirmed" | "sending" | "partially_paid" => Status::Pending,
        "finished" => Status::Paid,
        "failed" => Status::Failed,
        "expired" => Status::Expired,
        "refunded" => Status::Refunded,
        _ => {
            return Err(format!(
                "unknown nowpayments payment_status: {payment_status}"
            ))
        }
    };
    let currency = jstr(&j, "price_currency").to_ascii_uppercase();
    let price = jdecimal(&j, "price_amount");
    let amount = if price.is_empty() || currency.is_empty() {
        None
    } else {
        parse_minor(&price, &currency)
    };
    let payment_id = jid(&j, "payment_id");
    Ok(StatusUpdate {
        status,
        paid_amount_minor: amount,
        provider_ref: if payment_id.is_empty() {
            provider_ref.to_string()
        } else {
            payment_id
        },
    })
}

/// NOWPayments tidak punya cancel API: cancel lokal seperti asli.
pub fn nowpayments_cancel(
    _cfg: &Config,
    _http: &dyn Http,
    _provider_ref: &str,
) -> ProviderResult<()> {
    Ok(())
}

/// Refund NOWPayments manual via dashboard, persis manager.cpp asli.
pub fn nowpayments_refund(
    _cfg: &Config,
    _http: &dyn Http,
    _capture_id: &str,
    _amount_minor: i64,
    _currency: &str,
) -> ProviderResult<()> {
    Err("nowpayments refunds are manual via dashboard".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Provider;
    use std::sync::Mutex as StdMutex;

    type Call = (String, String, Vec<(String, String)>, String);

    struct Mock {
        handler: Box<dyn Fn(&str, &str, &str) -> Result<(u16, String), String> + Send + Sync>,
        calls: StdMutex<Vec<Call>>,
    }

    impl Mock {
        fn new(
            handler: impl Fn(&str, &str, &str) -> Result<(u16, String), String> + Send + Sync + 'static,
        ) -> Self {
            Self {
                handler: Box::new(handler),
                calls: StdMutex::new(Vec::new()),
            }
        }
        fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Http for Mock {
        fn request(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            body: &str,
        ) -> Result<(u16, String), String> {
            self.calls.lock().unwrap().push((
                method.into(),
                url.into(),
                headers.to_vec(),
                body.into(),
            ));
            (self.handler)(method, url, body)
        }
    }

    fn header<'a>(call: &'a Call, name: &str) -> Option<&'a str> {
        call.2
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    // Cache token PayPal global satu slot (persis asli): test PayPal
    // diserialkan supaya hitungan request deterministik.
    static PAYPAL_TEST_LOCK: StdMutex<()> = StdMutex::new(());

    fn paypal_test_guard() -> std::sync::MutexGuard<'static, ()> {
        PAYPAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    // Client id unik per test: cache token PayPal global per base|id.
    fn paypal_cfg(client_id: &str) -> Config {
        Config {
            paypal_client_id: client_id.into(),
            paypal_client_secret: "secret".into(),
            checkout_success_url: "https://example.com/payment/success".into(),
            checkout_cancel_url: "https://example.com/payment/cancel".into(),
            ..Default::default()
        }
    }

    fn req(provider: Provider) -> CreateRequest {
        CreateRequest {
            player_id: 0,
            amount_minor: 1050,
            currency: "USD".into(),
            provider,
            method: 0,
            channel: String::new(),
            reference: "farhan".into(),
            description: "Donasi server".into(),
            expiry_seconds: 900,
            customer_name: String::new(),
            customer_email: "player@example.com".into(),
            customer_phone: String::new(),
            token_id: String::new(),
            order_id: "PAY-20261224-0001".into(),
        }
    }

    fn oauth_ok(url: &str) -> Option<Result<(u16, String), String>> {
        url.ends_with("/v1/oauth2/token").then(|| {
            Ok((
                200,
                r#"{"access_token":"tok-1","token_type":"Bearer","expires_in":32400}"#.into(),
            ))
        })
    }

    #[test]
    fn paypal_create_oauth_then_approve_link() {
        let _guard = paypal_test_guard();
        let mock = Mock::new(|method, url, _| {
            if let Some(r) = oauth_ok(url) {
                return r;
            }
            assert_eq!(method, "POST");
            assert_eq!(url, "https://api-m.sandbox.paypal.com/v2/checkout/orders");
            Ok((201, r#"{"id":"5O190127TN364715T","status":"PAYER_ACTION_REQUIRED","links":[
                {"href":"https://api-m.sandbox.paypal.com/v2/checkout/orders/5O190127TN364715T","rel":"self"},
                {"href":"https://www.sandbox.paypal.com/checkoutnow?token=5O190127TN364715T","rel":"payer-action"}]}"#.into()))
        });
        let created = paypal_create(&paypal_cfg("cid-create"), &mock, &req(Provider::PayPal))
            .expect("create");
        assert_eq!(created.provider_ref, "5O190127TN364715T");
        assert_eq!(created.order_id, "PAY-20261224-0001");
        assert_eq!(created.instruction_type, INSTR_REDIRECT_URL);
        assert_eq!(created.instruction_label, "PayPal");
        assert_eq!(
            created.checkout_url,
            "https://www.sandbox.paypal.com/checkoutnow?token=5O190127TN364715T"
        );
        assert_eq!(created.instruction_value, created.checkout_url);
        let calls = mock.calls();
        assert_eq!(calls.len(), 2);
        // OAuth Basic client_id:secret + grant form.
        let basic = base64::engine::general_purpose::STANDARD.encode("cid-create:secret");
        assert_eq!(
            header(&calls[0], "Authorization"),
            Some(format!("Basic {basic}").as_str())
        );
        assert_eq!(calls[0].3, "grant_type=client_credentials");
        // Order: Bearer, request-id = order_id, amount major USD.
        assert_eq!(header(&calls[1], "Authorization"), Some("Bearer tok-1"));
        assert_eq!(
            header(&calls[1], "PayPal-Request-Id"),
            Some("PAY-20261224-0001")
        );
        let body: Value = serde_json::from_str(&calls[1].3).unwrap();
        assert_eq!(body["intent"], "CAPTURE");
        assert_eq!(
            body["purchase_units"][0]["reference_id"],
            "PAY-20261224-0001"
        );
        assert_eq!(body["purchase_units"][0]["custom_id"], "farhan");
        assert_eq!(body["purchase_units"][0]["amount"]["value"], "10.50");
        assert_eq!(body["purchase_units"][0]["amount"]["currency_code"], "USD");
        let ctx = &body["payment_source"]["paypal"]["experience_context"];
        assert_eq!(ctx["return_url"], "https://example.com/payment/success");
        assert_eq!(ctx["cancel_url"], "https://example.com/payment/cancel");
        assert_eq!(ctx["user_action"], "PAY_NOW");
    }

    #[test]
    fn paypal_status_approved_captures_automatically() {
        let _guard = paypal_test_guard();
        let mock = Mock::new(|method, url, _| {
            if let Some(r) = oauth_ok(url) {
                return r;
            }
            if url.ends_with("/capture") {
                assert_eq!(method, "POST");
                return Ok((
                    201,
                    r#"{"id":"5O190127TN364715T","status":"COMPLETED","purchase_units":[
                    {"amount":{"currency_code":"USD","value":"10.50"},
                     "payments":{"captures":[{"id":"2GG279541U471931P","status":"COMPLETED",
                        "amount":{"currency_code":"USD","value":"10.50"}}]}}]}"#
                        .into(),
                ));
            }
            Ok((200, r#"{"id":"5O190127TN364715T","status":"APPROVED","purchase_units":[
                {"amount":{"currency_code":"USD","value":"10.50"},"reference_id":"PAY-20261224-0001"}]}"#.into()))
        });
        let update =
            paypal_status(&paypal_cfg("cid-capture"), &mock, "5O190127TN364715T").expect("status");
        assert_eq!(update.status, Status::Paid);
        assert_eq!(update.paid_amount_minor, Some(1050));
        assert_eq!(update.provider_ref, "2GG279541U471931P"); // capture id
        let calls = mock.calls();
        assert_eq!(calls.len(), 3); // oauth + GET + capture (token cached)
        assert!(calls[2]
            .1
            .ends_with("/v2/checkout/orders/5O190127TN364715T/capture"));
        assert_eq!(calls[2].3, "{}");
    }

    #[test]
    fn paypal_status_pending_voided_and_cancel_local() {
        let _guard = paypal_test_guard();
        let mock = Mock::new(|_, url, _| {
            if let Some(r) = oauth_ok(url) {
                return r;
            }
            if url.contains("VOIDED1") {
                return Ok((200, r#"{"id":"VOIDED1","status":"VOIDED"}"#.into()));
            }
            Ok((
                200,
                r#"{"id":"CREATED1","status":"CREATED","purchase_units":[
                {"amount":{"currency_code":"IDR","value":"10000"}}]}"#
                    .into(),
            ))
        });
        let cfg = paypal_cfg("cid-pending");
        let pending = paypal_status(&cfg, &mock, "CREATED1").expect("pending");
        assert_eq!(pending.status, Status::Pending);
        assert_eq!(pending.paid_amount_minor, Some(10000)); // IDR tanpa minor
        assert_eq!(pending.provider_ref, "CREATED1");
        let voided = paypal_status(&cfg, &mock, "VOIDED1").expect("voided");
        assert_eq!(voided.status, Status::Cancelled);
        // Cancel lokal: tanpa request HTTP sama sekali.
        let before = mock.calls().len();
        paypal_cancel(&cfg, &mock, "CREATED1").expect("cancel lokal");
        assert_eq!(mock.calls().len(), before);
    }

    #[test]
    fn paypal_refund_partial_full_and_production_base() {
        let _guard = paypal_test_guard();
        let mock = Mock::new(|_, url, _| {
            if let Some(r) = oauth_ok(url) {
                return r;
            }
            Ok((201, r#"{"id":"REF1","status":"COMPLETED"}"#.into()))
        });
        let mut cfg = paypal_cfg("cid-refund");
        cfg.paypal_production = true;
        paypal_refund(&cfg, &mock, "2GG279541U471931P", 500, "USD").expect("partial");
        paypal_refund(&cfg, &mock, "2GG279541U471931P", 0, "USD").expect("full");
        let calls = mock.calls();
        assert_eq!(
            calls[0].1,
            "https://api-m.paypal.com/v1/oauth2/token" // production, bukan sandbox
        );
        assert!(calls[1]
            .1
            .ends_with("/v2/payments/captures/2GG279541U471931P/refund"));
        let body: Value = serde_json::from_str(&calls[1].3).unwrap();
        assert_eq!(body["amount"]["value"], "5.00");
        assert_eq!(body["amount"]["currency_code"], "USD");
        assert_eq!(calls[2].3, "{}"); // 0 = refund penuh
        assert!(paypal_refund(&cfg, &mock, "", 500, "USD").is_err());
    }

    #[test]
    fn paypal_error_mapping_and_already_captured() {
        let _guard = paypal_test_guard();
        let mock = Mock::new(|_, url, _| {
            if let Some(r) = oauth_ok(url) {
                return r;
            }
            Ok((422, r#"{"name":"UNPROCESSABLE_ENTITY","message":"The requested action could not be performed.",
                "details":[{"issue":"ORDER_NOT_APPROVED","description":"Order not approved"}]}"#.into()))
        });
        let err = paypal_create(&paypal_cfg("cid-error"), &mock, &req(Provider::PayPal))
            .expect_err("harus error");
        assert!(err.contains("UNPROCESSABLE_ENTITY"), "{err}");
        assert!(err.contains("ORDER_NOT_APPROVED"), "{err}");
        assert!(err.contains("[paypal HTTP 422]"), "{err}");

        // Capture balapan: ORDER_ALREADY_CAPTURED -> GET ulang state asli.
        let gets = StdMutex::new(0);
        let mock = Mock::new(move |_, url, _| {
            if let Some(r) = oauth_ok(url) {
                return r;
            }
            if url.ends_with("/capture") {
                return Ok((422, r#"{"name":"UNPROCESSABLE_ENTITY","details":[{"issue":"ORDER_ALREADY_CAPTURED"}]}"#.into()));
            }
            let mut n = gets.lock().unwrap();
            *n += 1;
            if *n == 1 {
                Ok((200, r#"{"id":"ORD1","status":"APPROVED"}"#.into()))
            } else {
                Ok((
                    200,
                    r#"{"id":"ORD1","status":"COMPLETED","purchase_units":[
                    {"payments":{"captures":[{"id":"CAP1","status":"COMPLETED",
                        "amount":{"currency_code":"USD","value":"10.50"}}]}}]}"#
                        .into(),
                ))
            }
        });
        let update = paypal_status(&paypal_cfg("cid-raced"), &mock, "ORD1").expect("raced");
        assert_eq!(update.status, Status::Paid);
        assert_eq!(update.provider_ref, "CAP1");
    }

    fn stripe_cfg() -> Config {
        Config {
            stripe_secret_key: "sk_test_x".into(),
            stripe_payment_method_types: "card, ovo".into(),
            checkout_success_url: "https://example.com/payment/success".into(),
            checkout_cancel_url: "https://example.com/payment/cancel".into(),
            mock_base: "http://mock.local/".into(), // trailing slash dibuang
            ..Default::default()
        }
    }

    #[test]
    fn stripe_create_form_and_session_parse() {
        let mock = Mock::new(|method, url, _| {
            assert_eq!(method, "POST");
            assert_eq!(url, "http://mock.local/v1/checkout/sessions");
            Ok((
                200,
                r#"{"id":"cs_test_1","url":"https://checkout.stripe.com/c/pay/cs_test_1",
                "payment_intent":"pi_1","status":"open","payment_status":"unpaid"}"#
                    .into(),
            ))
        });
        let mut r = req(Provider::Stripe);
        r.amount_minor = 10000;
        r.currency = "IDR".into();
        let created = stripe_create(&stripe_cfg(), &mock, &r).expect("create");
        assert_eq!(created.provider_ref, "cs_test_1");
        assert_eq!(created.instruction_type, INSTR_REDIRECT_URL);
        assert_eq!(created.instruction_label, "Stripe");
        assert_eq!(
            created.checkout_url,
            "https://checkout.stripe.com/c/pay/cs_test_1"
        );
        let calls = mock.calls();
        assert_eq!(header(&calls[0], "Authorization"), Some("Bearer sk_test_x"));
        assert_eq!(
            header(&calls[0], "Idempotency-Key"),
            Some("PAY-20261224-0001")
        );
        let form = &calls[0].3;
        assert!(form.contains("mode=payment"), "{form}");
        assert!(form.contains("payment_method_types[0]=card"), "{form}");
        assert!(form.contains("payment_method_types[1]=ovo"), "{form}");
        assert!(
            form.contains("line_items[0][price_data][currency]=idr"),
            "{form}"
        );
        // IDR zero-decimal: unit_amount minor lolos apa adanya.
        assert!(
            form.contains("line_items[0][price_data][unit_amount]=10000"),
            "{form}"
        );
        assert!(
            form.contains("client_reference_id=PAY-20261224-0001"),
            "{form}"
        );
        assert!(
            form.contains("customer_email=player%40example.com"),
            "{form}"
        );
        assert!(
            form.contains("metadata[order_id]=PAY-20261224-0001"),
            "{form}"
        );
        assert!(form.contains("expires_at="), "{form}");
        // Placeholder Stripe bertahan literal di form.
        assert!(
            form.contains("success_url=https%3A%2F%2Fexample.com%2Fpayment%2Fsuccess%3Fsession_id%3D{CHECKOUT_SESSION_ID}"),
            "{form}"
        );
    }

    #[test]
    fn stripe_status_paid_cancel_and_refund() {
        let mock = Mock::new(|method, url, _| {
            if url.ends_with("/expire") {
                assert_eq!(method, "POST");
                return Ok((200, r#"{"id":"cs_test_1","status":"expired"}"#.into()));
            }
            if url.ends_with("/v1/refunds") {
                return Ok((
                    200,
                    r#"{"id":"re_1","status":"succeeded","amount":1050}"#.into(),
                ));
            }
            Ok((
                200,
                r#"{"id":"cs_test_1","status":"complete","payment_status":"paid",
                "amount_total":1050,"currency":"usd","payment_intent":"pi_1"}"#
                    .into(),
            ))
        });
        let cfg = stripe_cfg();
        let update = stripe_status(&cfg, &mock, "cs_test_1").expect("status");
        assert_eq!(update.status, Status::Paid);
        assert_eq!(update.paid_amount_minor, Some(1050));
        assert_eq!(update.provider_ref, "pi_1"); // payment_intent utk refund
        stripe_cancel(&cfg, &mock, "cs_test_1").expect("cancel");
        stripe_refund(&cfg, &mock, "pi_1", 1050, "USD").expect("refund");
        let calls = mock.calls();
        assert!(calls[1]
            .1
            .ends_with("/v1/checkout/sessions/cs_test_1/expire"));
        assert_eq!(calls[2].3, "payment_intent=pi_1&amount=1050");
        assert_eq!(
            header(&calls[2], "Idempotency-Key"),
            Some("pi_1-refund-1050")
        );
        assert!(stripe_refund(&cfg, &mock, "", 1050, "USD").is_err());
        assert!(stripe_refund(&cfg, &mock, "pi_1", -1, "USD").is_err());
    }

    #[test]
    fn stripe_error_mapping() {
        let mock = Mock::new(|_, _, _| {
            Ok((
                400,
                r#"{"error":{"code":"parameter_missing",
                "message":"Missing required param: success_url.","type":"invalid_request_error"}}"#
                    .into(),
            ))
        });
        let err =
            stripe_create(&stripe_cfg(), &mock, &req(Provider::Stripe)).expect_err("harus error");
        assert_eq!(
            err,
            "Missing required param: success_url. (parameter_missing)"
        );
        // Transport error diteruskan apa adanya seperti asli.
        let mock = Mock::new(|_, _, _| Err("connection refused".to_string()));
        let err = stripe_status(&stripe_cfg(), &mock, "cs_test_1").expect_err("transport");
        assert_eq!(err, "connection refused");
    }

    fn nowpayments_cfg() -> Config {
        Config {
            nowpayments_api_key: "np-key".into(),
            ..Default::default()
        }
    }

    #[test]
    fn nowpayments_create_crypto_address_instruction() {
        let mock = Mock::new(|method, url, _| {
            assert_eq!(method, "POST");
            assert_eq!(url, "https://api.nowpayments.io/v1/payment");
            Ok((
                201,
                r#"{"payment_id":5745454081,"payment_status":"waiting",
                "pay_address":"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
                "pay_amount":0.00012345,"pay_currency":"btc",
                "price_amount":10000,"price_currency":"idr"}"#
                    .into(),
            ))
        });
        let mut r = req(Provider::NowPayments);
        r.amount_minor = 10000;
        r.currency = "IDR".into();
        r.channel = "BTC".into(); // pay_currency dari channel
        let created = nowpayments_create(&nowpayments_cfg(), &mock, &r).expect("create");
        assert_eq!(created.provider_ref, "5745454081");
        assert_eq!(created.instruction_type, INSTR_CRYPTO_ADDRESS);
        assert_eq!(
            created.instruction_value,
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
        );
        assert_eq!(created.instruction_label, "BTC 0.00012345");
        assert!(created.checkout_url.is_empty());
        let calls = mock.calls();
        assert_eq!(header(&calls[0], "x-api-key"), Some("np-key"));
        let body: Value = serde_json::from_str(&calls[0].3).unwrap();
        assert_eq!(body["price_amount"], 10000); // IDR major = minor
        assert_eq!(body["price_currency"], "idr");
        assert_eq!(body["pay_currency"], "btc");
        assert_eq!(body["order_id"], "PAY-20261224-0001");
        assert_eq!(body["order_description"], "Donasi server");
    }

    #[test]
    fn nowpayments_status_finished_cancel_local_refund_manual() {
        let mock = Mock::new(|_, url, _| {
            assert!(url.ends_with("/v1/payment/5745454081"), "{url}");
            Ok((
                200,
                r#"{"payment_id":5745454081,"payment_status":"finished",
                "price_amount":10.5,"price_currency":"usd"}"#
                    .into(),
            ))
        });
        let cfg = nowpayments_cfg();
        let update = nowpayments_status(&cfg, &mock, "5745454081").expect("status");
        assert_eq!(update.status, Status::Paid);
        assert_eq!(update.paid_amount_minor, Some(1050));
        assert_eq!(update.provider_ref, "5745454081");
        let before = mock.calls().len();
        nowpayments_cancel(&cfg, &mock, "5745454081").expect("cancel lokal");
        assert_eq!(mock.calls().len(), before);
        let err =
            nowpayments_refund(&cfg, &mock, "5745454081", 1050, "USD").expect_err("refund manual");
        assert_eq!(err, "nowpayments refunds are manual via dashboard");
    }

    #[test]
    fn nowpayments_error_mapping_and_amount_format() {
        let mock = Mock::new(|_, _, _| {
            Ok((
                401,
                r#"{"code":"INVALID_API_KEY","message":"Invalid api key"}"#.into(),
            ))
        });
        let err = nowpayments_create(&nowpayments_cfg(), &mock, &req(Provider::NowPayments))
            .expect_err("harus error");
        assert_eq!(err, "Invalid api key (INVALID_API_KEY)");
        // Minor<->major per currency persis asli.
        assert_eq!(format_minor(10000, "IDR"), "10000");
        assert_eq!(format_minor(1050, "USD"), "10.50");
        assert_eq!(format_minor(5, "USD"), "0.05");
        assert_eq!(format_minor(1234, "KWD"), "1.234");
        assert_eq!(parse_minor("10.5", "USD"), Some(1050));
        assert_eq!(parse_minor("10000.0", "IDR"), None); // presisi berlebih
        assert_eq!(parse_minor("10.505", "USD"), None);
    }
}
