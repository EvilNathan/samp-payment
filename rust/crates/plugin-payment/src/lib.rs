//! samp-payment ditulis ulang Rust (Fase 8 P1) di ABI plugin v1.
//!
//! API Pawn persis plugin C++ v0.1.0: 18 native `PAY_` + 16 native
//! `QRIS_`, 5 forward `OnPayment*` + 5 forward `OnQRIS*` (keduanya
//! menyala untuk tiap event, seperti asli). Gamemode lama jalan
//! tanpa ubah `.pwn`/`.inc`.

pub mod config;
pub mod core;
pub mod crypto;
pub mod http;
pub mod providers_a;
pub mod providers_b;
pub mod qr;
pub mod types;
pub mod webhook;

use core::{ApplyOutcome, Invoice, Store};
use samp_plugin_sdk::{ForwardTarget, Host, Plugin, Value};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use types::{Config, CreateRequest, Provider, Status};

struct Inner {
    cfg: Config,
    store: Store,
    seen_events: HashSet<String>,
}

type Shared = Arc<Mutex<Inner>>;

#[derive(Default)]
pub struct PaymentPlugin {
    state: Option<Shared>,
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn cell(v: i64) -> Value {
    Value::Cell(v as i32)
}

/// Nyalakan forward QRIS_ + PAY_ untuk satu transisi (main thread).
fn fire_status(host: &Host, inv: &Invoice, old: Status, fire_paid: bool) {
    let _ = host.call_forward(
        ForwardTarget::All,
        "OnQRISStatusChange",
        "iiiis",
        &[
            cell(inv.id as i64),
            cell(inv.player_id as i64),
            cell(old as i64),
            cell(inv.status as i64),
            Value::Str(inv.order_id.clone()),
        ],
    );
    let _ = host.call_forward(
        ForwardTarget::All,
        "OnPaymentStatusChange",
        "iiiis",
        &[
            cell(inv.id as i64),
            cell(inv.player_id as i64),
            cell(old as i64),
            cell(inv.status as i64),
            Value::Str(inv.order_id.clone()),
        ],
    );
    match inv.status {
        Status::Paid if fire_paid => {
            let _ = host.call_forward(
                ForwardTarget::All,
                "OnQRISPaid",
                "iiiss",
                &[
                    cell(inv.id as i64),
                    cell(inv.player_id as i64),
                    cell(inv.amount_minor),
                    Value::Str(inv.order_id.clone()),
                    Value::Str(inv.reference.clone()),
                ],
            );
            let _ = host.call_forward(
                ForwardTarget::All,
                "OnPaymentPaid",
                "iiiissis",
                &[
                    cell(inv.id as i64),
                    cell(inv.player_id as i64),
                    cell(inv.provider as i64),
                    cell(inv.method as i64),
                    Value::Str(inv.currency.clone()),
                    cell(inv.amount_minor),
                    Value::Str(inv.order_id.clone()),
                    Value::Str(inv.reference.clone()),
                ],
            );
        }
        Status::Expired => {
            let _ = host.call_forward(
                ForwardTarget::All,
                "OnQRIExpired",
                "iis",
                &[
                    cell(inv.id as i64),
                    cell(inv.player_id as i64),
                    Value::Str(inv.order_id.clone()),
                ],
            );
            let _ = host.call_forward(
                ForwardTarget::All,
                "OnPaymentExpired",
                "iis",
                &[
                    cell(inv.id as i64),
                    cell(inv.player_id as i64),
                    Value::Str(inv.order_id.clone()),
                ],
            );
        }
        _ => {}
    }
}

fn fire_created(host: &Host, inv: &Invoice, success: bool) {
    let _ = host.call_forward(
        ForwardTarget::All,
        "OnQRISCreated",
        "iiisss",
        &[
            cell(inv.id as i64),
            cell(inv.player_id as i64),
            cell(success as i64),
            Value::Str(inv.order_id.clone()),
            Value::Str(inv.qr_string.clone()),
            Value::Str(inv.qr_url.clone()),
        ],
    );
    let _ = host.call_forward(
        ForwardTarget::All,
        "OnPaymentCreated",
        "iiiiisisisss",
        &[
            cell(inv.id as i64),
            cell(inv.player_id as i64),
            cell(success as i64),
            cell(inv.provider as i64),
            cell(inv.method as i64),
            Value::Str(inv.currency.clone()),
            cell(inv.amount_minor),
            Value::Str(inv.order_id.clone()),
            cell(inv.instruction_type as i64),
            Value::Str(inv.instruction_value.clone()),
            Value::Str(inv.instruction_label.clone()),
            Value::Str(inv.checkout_url.clone()),
        ],
    );
}

fn fire_failed(host: &Host, inv: &Invoice, reason: &str) {
    for name in ["OnQRISFailed", "OnPaymentFailed"] {
        let _ = host.call_forward(
            ForwardTarget::All,
            name,
            "iiss",
            &[
                cell(inv.id as i64),
                cell(inv.player_id as i64),
                Value::Str(inv.order_id.clone()),
                Value::Str(reason.to_string()),
            ],
        );
    }
}

/// Terapkan status baru ke invoice; nyalakan forward bila sah.
fn apply_and_fire(host: &Host, state: &Shared, id: i32, new: Status, paid: Option<i64>) {
    let outcome = {
        let mut inner = state.lock().unwrap();
        let out = inner.store.apply_status(id, new, paid);
        match out {
            ApplyOutcome::Applied { old, fire_paid } => {
                inner.store.get(id).cloned().map(|inv| (inv, old, fire_paid))
            }
            _ => None,
        }
    };
    if let Some((inv, old, fire_paid)) = outcome {
        fire_status(host, &inv, old, fire_paid);
    }
}

fn provider_create(
    cfg: &Config,
    http: &dyn types::Http,
    req: &CreateRequest,
) -> types::ProviderResult<types::Created> {
    match req.provider {
        Provider::Midtrans => providers_a::midtrans_create(cfg, http, req),
        Provider::Xendit => providers_a::xendit_create(cfg, http, req),
        Provider::PayPal => providers_b::paypal_create(cfg, http, req),
        Provider::Stripe => providers_b::stripe_create(cfg, http, req),
        Provider::NowPayments => providers_b::nowpayments_create(cfg, http, req),
    }
}

fn provider_status(
    cfg: &Config,
    http: &dyn types::Http,
    inv: &Invoice,
) -> types::ProviderResult<types::StatusUpdate> {
    match inv.provider {
        Provider::Midtrans => providers_a::midtrans_status(cfg, http, &inv.order_id),
        Provider::Xendit => providers_a::xendit_status(cfg, http, &inv.provider_ref),
        Provider::PayPal => providers_b::paypal_status(cfg, http, &inv.provider_ref),
        Provider::Stripe => providers_b::stripe_status(cfg, http, &inv.provider_ref),
        Provider::NowPayments => providers_b::nowpayments_status(cfg, http, &inv.provider_ref),
    }
}

fn provider_cancel(cfg: &Config, http: &dyn types::Http, inv: &Invoice) -> types::ProviderResult<()> {
    match inv.provider {
        Provider::Midtrans => providers_a::midtrans_cancel(cfg, http, &inv.order_id),
        Provider::Xendit => providers_a::xendit_cancel(cfg, http, &inv.provider_ref),
        Provider::PayPal => providers_b::paypal_cancel(cfg, http, &inv.provider_ref),
        Provider::Stripe => providers_b::stripe_cancel(cfg, http, &inv.provider_ref),
        Provider::NowPayments => providers_b::nowpayments_cancel(cfg, http, &inv.provider_ref),
    }
}

fn provider_refund(
    cfg: &Config,
    http: &dyn types::Http,
    inv: &Invoice,
    amount_minor: i64,
    reason: &str,
) -> types::ProviderResult<()> {
    match inv.provider {
        Provider::Midtrans => providers_a::midtrans_refund(cfg, http, &inv.order_id, amount_minor, reason),
        Provider::Xendit => providers_a::xendit_refund(cfg, http, &inv.provider_ref, amount_minor, reason),
        Provider::PayPal => {
            providers_b::paypal_refund(cfg, http, &inv.provider_ref, amount_minor, &inv.currency)
        }
        Provider::Stripe => providers_b::stripe_refund(cfg, http, &inv.provider_ref, amount_minor, reason),
        Provider::NowPayments => {
            providers_b::nowpayments_refund(cfg, http, &inv.provider_ref, amount_minor, reason)
        }
    }
}

/// Mulai buat invoice (async); return id atau 0 bila validasi gagal.
fn start_create(host: &Host, state: &Shared, req: CreateRequest) -> i32 {
    let (cfg, id) = {
        let mut inner = state.lock().unwrap();
        if !inner.cfg.provider_ready(req.provider) {
            return 0;
        }
        let expiry = core::resolve_expiry_seconds(req.expiry_seconds, inner.cfg.default_expiry_seconds);
        let inv = Invoice {
            player_id: req.player_id,
            amount_minor: req.amount_minor,
            currency: req.currency.clone(),
            provider: req.provider,
            method: req.method,
            channel: req.channel.clone(),
            reference: req.reference.clone(),
            description: req.description.clone(),
            order_id: req.order_id.clone(),
            status: Status::Pending,
            created_at: now_secs(),
            expires_at: now_secs() + expiry as i64,
            ..Default::default()
        };
        let id = inner.store.create(inv);
        (inner.cfg.clone(), id)
    };
    let state2 = state.clone();
    let host2 = *host;
    host.spawn_async(move || {
        let result = provider_create(&cfg, &http::RealHttp, &req);
        host2.post_main_thread(move || {
            match result {
                Ok(created) => {
                    let inv = {
                        let mut inner = state2.lock().unwrap();
                        if let Some(inv) = inner.store.get_mut(id) {
                            inv.order_id = if created.order_id.is_empty() {
                                inv.order_id.clone()
                            } else {
                                created.order_id
                            };
                            inv.instruction_type = created.instruction_type;
                            inv.instruction_value = created.instruction_value;
                            inv.instruction_label = created.instruction_label;
                            inv.checkout_url = created.checkout_url;
                            inv.qr_string = created.qr_string;
                            inv.qr_url = created.qr_url;
                            inv.provider_ref = created.provider_ref;
                        }
                        inner.store.get(id).cloned()
                    };
                    if let Some(inv) = inv {
                        fire_created(&host2, &inv, true);
                    }
                }
                Err(reason) => {
                    let inv = {
                        let mut inner = state2.lock().unwrap();
                        let _ = inner.store.apply_status(id, Status::Failed, None);
                        inner.store.get(id).cloned()
                    };
                    if let Some(inv) = inv {
                        fire_created(&host2, &inv, false);
                        fire_failed(&host2, &inv, &reason);
                    }
                }
            }
        });
    });
    id
}

fn start_status_check(host: &Host, state: &Shared, id: i32) -> bool {
    let (cfg, inv) = {
        let inner = state.lock().unwrap();
        match inner.store.get(id) {
            Some(inv) if !inv.status.is_final() => (inner.cfg.clone(), inv.clone()),
            _ => return false,
        }
    };
    let state2 = state.clone();
    let host2 = *host;
    host.spawn_async(move || {
        if let Ok(upd) = provider_status(&cfg, &http::RealHttp, &inv) {
            host2.post_main_thread(move || {
                if !upd.provider_ref.is_empty() {
                    let mut inner = state2.lock().unwrap();
                    if let Some(i) = inner.store.get_mut(id) {
                        i.provider_ref = upd.provider_ref.clone();
                    }
                }
                if upd.status != Status::None {
                    apply_and_fire(&host2, &state2, id, upd.status, upd.paid_amount_minor);
                }
            });
        }
    });
    true
}

impl Plugin for PaymentPlugin {
    fn name(&self) -> &'static str {
        "samp-payment"
    }
    fn version(&self) -> &'static str {
        "0.2.0-rust"
    }
    fn capabilities(&self) -> u64 {
        samp_plugin_sdk::abi::CAP_ASYNC
            | samp_plugin_sdk::abi::CAP_TIMER
            | samp_plugin_sdk::abi::CAP_FORWARD
    }

    fn on_load(&mut self, host: &Host) -> Result<(), String> {
        let cfg = config::load_from(std::path::Path::new("."));
        let state: Shared = Arc::new(Mutex::new(Inner {
            cfg: cfg.clone(),
            store: Store::new(),
            seen_events: HashSet::new(),
        }));
        self.state = Some(state.clone());

        // Webhook listener di thread sendiri; event -> main thread.
        {
            let state_w = state.clone();
            let host_w = *host;
            std::thread::spawn(move || {
                let on_event = move |ev: webhook::WebhookEvent| {
                    let state2 = state_w.clone();
                    host_w.post_main_thread(move || {
                        if ev.status == Status::None {
                            return;
                        }
                        let id = {
                            let mut inner = state2.lock().unwrap();
                            if !ev.event_id.is_empty()
                                && !inner.seen_events.insert(ev.event_id.clone())
                            {
                                return; // replay
                            }
                            match inner.store.by_order_id(&ev.order_id) {
                                Some(inv) => inv.id,
                                None => return,
                            }
                        };
                        if !ev.provider_ref.is_empty() || !ev.capture_id.is_empty() {
                            let mut inner = state2.lock().unwrap();
                            if let Some(inv) = inner.store.get_mut(id) {
                                let r = if ev.capture_id.is_empty() {
                                    &ev.provider_ref
                                } else {
                                    &ev.capture_id
                                };
                                if !r.is_empty() {
                                    inv.provider_ref = r.clone();
                                }
                            }
                        }
                        apply_and_fire(&host_w, &state2, id, ev.status, ev.amount_minor);
                    });
                };
                if let Err(e) = webhook::run_webhook_server(cfg, on_event) {
                    host_w.log_error(&format!("[payment] webhook server gagal: {e} (polling tetap jalan)"));
                }
            });
        }

        // Polling fallback + expiry lokal.
        {
            let state_p = state.clone();
            let host_p = *host;
            let interval = (state.lock().unwrap().cfg.poll_interval_seconds.max(5)) * 1000;
            host.set_timer(interval, true, move || {
                let pending: Vec<i32> = {
                    let inner = state_p.lock().unwrap();
                    inner.store.pending().iter().map(|i| i.id).collect()
                };
                for id in pending {
                    let expired = {
                        let inner = state_p.lock().unwrap();
                        inner
                            .store
                            .get(id)
                            .map(|i| i.expires_at > 0 && now_secs() > i.expires_at + 3600)
                            .unwrap_or(false)
                    };
                    if expired {
                        apply_and_fire(&host_p, &state_p, id, Status::Expired, None);
                    } else {
                        start_status_check(&host_p, &state_p, id);
                    }
                }
            });
        }

        register_natives(host, &state)?;
        host.log_info("[payment] samp-payment Rust siap (PAY_ + QRIS_)");
        Ok(())
    }
}

fn register_natives(host: &Host, state: &Shared) -> Result<(), String> {
    macro_rules! reg {
        ($name:literal, $sig:literal, $body:expr) => {{
            let st = state.clone();
            host.register_native($name, $sig, move |call| {
                let state = &st;
                $body(call, state)
            })
            .map_err(|e| format!("{} gagal daftar: {e}", $name))?;
        }};
    }

    // ---- QRIS_ ----
    reg!("QRIS_CreateInvoice", "iissii", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        let amount = call.cell(1) as i64;
        if core::validate_qris_amount(amount).is_err() {
            return 0;
        }
        let provider = match call.cell(5) {
            -1 => match state.lock().unwrap().cfg.provider {
                Some(p) => p,
                None => return 0,
            },
            v => match Provider::from_cell(v) {
                Some(p @ (Provider::Midtrans | Provider::Xendit)) => p,
                _ => return 0,
            },
        };
        let req = CreateRequest {
            player_id: call.cell(0),
            amount_minor: amount,
            currency: "IDR".into(),
            provider,
            method: 0,
            channel: String::new(),
            reference: call.string(2),
            description: call.string(3),
            expiry_seconds: call.cell(4).max(0) as u32,
            customer_name: String::new(),
            customer_email: String::new(),
            customer_phone: String::new(),
            token_id: String::new(),
            order_id: core::make_order_id(core::ORDER_PREFIX),
        };
        start_create(&call.host(), state, req)
    });
    reg!("QRIS_CancelInvoice", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        cancel_native(call, state)
    });
    reg!("QRIS_CheckStatus", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        start_status_check(&call.host(), state, call.cell(0)) as i32
    });
    reg!("QRIS_RefundInvoice", "iis", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        refund_native(call, state, call.cell(1) as i64, call.string(2))
    });
    reg!("QRIS_GetStatus", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0)).map(|i| i.status as i32).unwrap_or(0)
    });
    reg!("QRIS_GetAmount", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0)).map(|i| i.amount_minor as i32).unwrap_or(0)
    });
    reg!("QRIS_GetProvider", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0)).map(|i| i.provider as i32).unwrap_or(-1)
    });
    reg!("QRIS_GetOrderId", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.order_id.clone())
    });
    reg!("QRIS_GetQRString", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.qr_string.clone())
    });
    reg!("QRIS_GetQRUrl", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.qr_url.clone())
    });
    reg!("QRIS_GetReference", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.reference.clone())
    });
    reg!("QRIS_GetQRSize", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0))
            .and_then(|i| qr::encode(&i.qr_string))
            .map(|m| m.size as i32)
            .unwrap_or(0)
    });
    reg!("QRIS_GetQRRow", "iiSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        let row = call.cell(1);
        let text = get_inv(state, call.cell(0))
            .and_then(|i| qr::encode(&i.qr_string))
            .filter(|_| row >= 0)
            .map(|m| qr::row_string(&m, row as usize))
            .unwrap_or_default();
        write_str(call, 2, &text)
    });
    reg!("QRIS_TextQRSize", "s", |call: &mut samp_plugin_sdk::NativeCall, _state: &Shared| {
        qr::encode(&call.string(0)).map(|m| m.size as i32).unwrap_or(0)
    });
    reg!("QRIS_TextQRRow", "siSi", |call: &mut samp_plugin_sdk::NativeCall, _state: &Shared| {
        let row = call.cell(1);
        let text = qr::encode(&call.string(0))
            .filter(|_| row >= 0)
            .map(|m| qr::row_string(&m, row as usize))
            .unwrap_or_default();
        write_str(call, 2, &text)
    });
    reg!("QRIS_IsReady", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        is_ready(state, call.cell(0))
    });

    // ---- PAY_ ----
    reg!("PAY_CreatePayment", "iisiisssissss", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        let amount = call.cell(1) as i64;
        let currency = call.string(2);
        let method = call.cell(4);
        if core::validate_payment(amount, &currency, method).is_err() {
            return 0;
        }
        let provider = match call.cell(3) {
            -1 => match state.lock().unwrap().cfg.provider {
                Some(p) => p,
                None => return 0,
            },
            v => match Provider::from_cell(v) {
                Some(p) => p,
                None => return 0,
            },
        };
        let req = CreateRequest {
            player_id: call.cell(0),
            amount_minor: amount,
            currency,
            provider,
            method,
            channel: call.string(5),
            reference: call.string(6),
            description: call.string(7),
            expiry_seconds: call.cell(8).max(0) as u32,
            customer_name: call.string(9),
            customer_email: call.string(10),
            customer_phone: call.string(11),
            token_id: call.string(12),
            order_id: core::make_order_id(core::ORDER_PREFIX),
        };
        start_create(&call.host(), state, req)
    });
    reg!("PAY_CancelPayment", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        cancel_native(call, state)
    });
    reg!("PAY_CheckStatus", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        start_status_check(&call.host(), state, call.cell(0)) as i32
    });
    reg!("PAY_RefundPayment", "iis", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        refund_native(call, state, call.cell(1) as i64, call.string(2))
    });
    reg!("PAY_GetStatus", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0)).map(|i| i.status as i32).unwrap_or(0)
    });
    reg!("PAY_GetAmount", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0)).map(|i| i.amount_minor as i32).unwrap_or(0)
    });
    reg!("PAY_GetProvider", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0)).map(|i| i.provider as i32).unwrap_or(-1)
    });
    reg!("PAY_GetMethod", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0)).map(|i| i.method).unwrap_or(0)
    });
    reg!("PAY_GetCurrency", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.currency.clone())
    });
    reg!("PAY_GetChannel", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.channel.clone())
    });
    reg!("PAY_GetOrderId", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.order_id.clone())
    });
    reg!("PAY_GetInstructionType", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        get_inv(state, call.cell(0)).map(|i| i.instruction_type).unwrap_or(0)
    });
    reg!("PAY_GetInstructionValue", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.instruction_value.clone())
    });
    reg!("PAY_GetInstructionLabel", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.instruction_label.clone())
    });
    reg!("PAY_GetCheckoutUrl", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.checkout_url.clone())
    });
    reg!("PAY_GetQRString", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.qr_string.clone())
    });
    reg!("PAY_GetReference", "iSi", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        write_field(call, state, |i| i.reference.clone())
    });
    reg!("PAY_IsReady", "i", |call: &mut samp_plugin_sdk::NativeCall, state: &Shared| {
        is_ready(state, call.cell(0))
    });
    Ok(())
}

fn get_inv(state: &Shared, id: i32) -> Option<Invoice> {
    state.lock().unwrap().store.get(id).cloned()
}

fn write_str(call: &mut samp_plugin_sdk::NativeCall, idx: usize, s: &str) -> i32 {
    if call.write_string(idx, s) {
        s.chars().count() as i32
    } else {
        0
    }
}

fn write_field(
    call: &mut samp_plugin_sdk::NativeCall,
    state: &Shared,
    f: impl Fn(&Invoice) -> String,
) -> i32 {
    let s = get_inv(state, call.cell(0)).map(|i| f(&i)).unwrap_or_default();
    write_str(call, 1, &s)
}

fn is_ready(state: &Shared, v: i32) -> i32 {
    let inner = state.lock().unwrap();
    let p = if v == -1 {
        inner.cfg.provider
    } else {
        Provider::from_cell(v)
    };
    p.map(|p| inner.cfg.provider_ready(p) as i32).unwrap_or(0)
}

fn cancel_native(call: &mut samp_plugin_sdk::NativeCall, state: &Shared) -> i32 {
    let id = call.cell(0);
    let (cfg, inv) = {
        let inner = state.lock().unwrap();
        match inner.store.get(id) {
            Some(inv) if inv.status == Status::Pending => (inner.cfg.clone(), inv.clone()),
            _ => return 0,
        }
    };
    let state2 = state.clone();
    let host = call.host();
    host.spawn_async(move || {
        let ok = provider_cancel(&cfg, &http::RealHttp, &inv).is_ok();
        if ok {
            host.post_main_thread(move || {
                apply_and_fire(&host, &state2, id, Status::Cancelled, None);
            });
        }
    });
    1
}

fn refund_native(
    call: &mut samp_plugin_sdk::NativeCall,
    state: &Shared,
    amount_minor: i64,
    reason: String,
) -> i32 {
    let id = call.cell(0);
    let (cfg, inv) = {
        let inner = state.lock().unwrap();
        match inner.store.get(id) {
            Some(inv) if inv.status == Status::Paid && amount_minor >= 0 && amount_minor <= inv.amount_minor => {
                (inner.cfg.clone(), inv.clone())
            }
            _ => return 0,
        }
    };
    let full = amount_minor == 0 || amount_minor == inv.amount_minor;
    let state2 = state.clone();
    let host = call.host();
    host.spawn_async(move || {
        let ok = provider_refund(&cfg, &http::RealHttp, &inv, amount_minor, &reason).is_ok();
        if ok && full {
            host.post_main_thread(move || {
                apply_and_fire(&host, &state2, id, Status::Refunded, None);
            });
        }
    });
    1
}

samp_plugin_sdk::export_plugin!(PaymentPlugin);
