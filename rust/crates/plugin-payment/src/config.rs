//! Konfigurasi plugin-payment: `payment.cfg`, ditimpa `qris.cfg`
//! (nama legacy), ditimpa env `QRIS_<KEY>` / `PAY_<KEY>`.
//!
//! Urutan dan default meniru samp-payment asli (`src/config.cpp` +
//! `payment.cfg.example`): file dibaca payment dulu lalu qris, env
//! tertinggi, dan di antara env `QRIS_` dicek sebelum `PAY_` (persis
//! `get()` asli). Nilai secret tidak pernah di-log di sini — modul ini
//! memang tidak me-log apa pun.
//!
//! Semantik nilai kosong/invalid juga mengikuti asli:
//! - field string berpenjaga (acquirer, bind, path webhook, URL
//!   checkout): kosong = pertahankan nilai sebelumnya;
//! - field secret/id: kosong = mengosongkan (file override contoh yang
//!   belum diisi akan menghapus key dari file sebelumnya, sama seperti
//!   asli — hati-hati menaruh kedua file sekaligus);
//! - bool/int/provider invalid atau kosong: kembali ke default bawaan,
//!   bukan mempertahankan nilai file sebelumnya.
//!
//! Key `*_base_url` / `order_prefix` dari config asli tidak ada di
//! [`Config`] kontrak integrator; pengganti override base untuk test
//! adalah `mock_base` dari env `PAY_MOCK_BASE` saja (bukan dari file).

use std::path::Path;

use crate::types::{Config, Provider};

/// Default persis `payment.cfg.example` / struct config asli.
pub fn defaults() -> Config {
    Config {
        provider: Some(Provider::Midtrans),
        midtrans_server_key: String::new(),
        midtrans_production: false,
        midtrans_acquirer: "gopay".to_string(),
        xendit_secret_key: String::new(),
        xendit_callback_token: String::new(),
        webhook_bind: "127.0.0.1".to_string(),
        webhook_port: 7780,
        webhook_path_midtrans: "/qris/midtrans".to_string(),
        webhook_path_xendit: "/qris/xendit".to_string(),
        webhook_path_paypal: "/payment/paypal".to_string(),
        webhook_path_stripe: "/payment/stripe".to_string(),
        webhook_path_nowpayments: "/payment/nowpayments".to_string(),
        poll_interval_seconds: 15,
        default_expiry_seconds: 900,
        paypal_client_id: String::new(),
        paypal_client_secret: String::new(),
        paypal_webhook_id: String::new(),
        paypal_production: false,
        stripe_secret_key: String::new(),
        stripe_webhook_secret: String::new(),
        stripe_payment_method_types: String::new(),
        nowpayments_api_key: String::new(),
        nowpayments_ipn_secret: String::new(),
        checkout_success_url: "https://example.com/payment/success".to_string(),
        checkout_cancel_url: "https://example.com/payment/cancel".to_string(),
        mock_base: String::new(),
    }
}

/// Muat config dari direktori server: `payment.cfg` lalu `qris.cfg`
/// (yang tidak ada dilewati), lalu env `QRIS_*`/`PAY_*`, terakhir
/// `PAY_MOCK_BASE`. Mulai dari [`defaults`].
pub fn load_from(dir: &Path) -> Config {
    load_from_with_env(dir, |key| std::env::var(key).ok())
}

/// Seperti [`load_from`] tapi sumber env disuntikkan (untuk test,
/// supaya tidak balapan mengubah env proses).
pub fn load_from_with_env(dir: &Path, get_env: impl Fn(&str) -> Option<String>) -> Config {
    let mut cfg = defaults();
    for name in ["payment.cfg", "qris.cfg"] {
        if let Ok(text) = std::fs::read_to_string(dir.join(name)) {
            parse_str(&text, &mut cfg);
        }
    }
    apply_env(&mut cfg, &get_env);
    cfg
}

/// Terapkan isi satu file config (`key=value` per baris) ke `cfg`.
/// Baris kosong, komentar `#`/`;`, dan baris tanpa `=` dilewati;
/// key tidak dikenal diabaikan. Panggil berurutan untuk layering
/// payment -> qris.
pub fn parse_str(text: &str, cfg: &mut Config) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        apply_kv(cfg, key.trim(), value.trim());
    }
}

/// Terapkan override env: untuk tiap key, `QRIS_<KEY>` dicek dulu
/// lalu `PAY_<KEY>` (persis asli); nilai kosong diabaikan.
/// `mock_base` hanya dari `PAY_MOCK_BASE`.
pub fn apply_env(cfg: &mut Config, get_env: &dyn Fn(&str) -> Option<String>) {
    for key in ENV_KEYS {
        let upper = key.to_ascii_uppercase();
        let value = get_env(&format!("QRIS_{upper}"))
            .filter(|v| !v.is_empty())
            .or_else(|| get_env(&format!("PAY_{upper}")).filter(|v| !v.is_empty()));
        if let Some(value) = value {
            apply_kv(cfg, key, value.trim());
        }
    }
    if let Some(mock) = get_env("PAY_MOCK_BASE").filter(|v| !v.is_empty()) {
        cfg.mock_base = mock.trim().to_string();
    }
}

/// Key file yang juga bisa di-set lewat env `QRIS_<KEY>`/`PAY_<KEY>`.
const ENV_KEYS: &[&str] = &[
    "provider",
    "midtrans_server_key",
    "midtrans_production",
    "midtrans_acquirer",
    "xendit_secret_key",
    "xendit_callback_token",
    "webhook_bind",
    "webhook_port",
    "webhook_path_midtrans",
    "webhook_path_xendit",
    "webhook_path_paypal",
    "webhook_path_stripe",
    "webhook_path_nowpayments",
    "poll_interval_seconds",
    "default_expiry_seconds",
    "paypal_client_id",
    "paypal_client_secret",
    "paypal_webhook_id",
    "paypal_production",
    "stripe_secret_key",
    "stripe_webhook_secret",
    "stripe_payment_method_types",
    "nowpayments_api_key",
    "nowpayments_ipn_secret",
    "checkout_success_url",
    "checkout_cancel_url",
];

fn apply_kv(cfg: &mut Config, key: &str, value: &str) {
    match key {
        // Provider tidak dikenal/kosong kembali ke Midtrans (asli:
        // hanya nama persis yang mengganti default).
        "provider" => cfg.provider = Some(Provider::from_name(value).unwrap_or(Provider::Midtrans)),
        // Secret/id: nilai kosong mengosongkan, sama seperti asli.
        "midtrans_server_key" => cfg.midtrans_server_key = value.to_string(),
        "xendit_secret_key" => cfg.xendit_secret_key = value.to_string(),
        "xendit_callback_token" => cfg.xendit_callback_token = value.to_string(),
        "paypal_client_id" => cfg.paypal_client_id = value.to_string(),
        "paypal_client_secret" => cfg.paypal_client_secret = value.to_string(),
        "paypal_webhook_id" => cfg.paypal_webhook_id = value.to_string(),
        "stripe_secret_key" => cfg.stripe_secret_key = value.to_string(),
        "stripe_webhook_secret" => cfg.stripe_webhook_secret = value.to_string(),
        "stripe_payment_method_types" => cfg.stripe_payment_method_types = value.to_string(),
        "nowpayments_api_key" => cfg.nowpayments_api_key = value.to_string(),
        "nowpayments_ipn_secret" => cfg.nowpayments_ipn_secret = value.to_string(),
        // String berpenjaga: kosong mempertahankan nilai sebelumnya.
        "midtrans_acquirer" => set_if_nonempty(&mut cfg.midtrans_acquirer, value),
        "webhook_bind" => set_if_nonempty(&mut cfg.webhook_bind, value),
        "webhook_path_midtrans" => set_if_nonempty(&mut cfg.webhook_path_midtrans, value),
        "webhook_path_xendit" => set_if_nonempty(&mut cfg.webhook_path_xendit, value),
        "webhook_path_paypal" => set_if_nonempty(&mut cfg.webhook_path_paypal, value),
        "webhook_path_stripe" => set_if_nonempty(&mut cfg.webhook_path_stripe, value),
        "webhook_path_nowpayments" => set_if_nonempty(&mut cfg.webhook_path_nowpayments, value),
        "checkout_success_url" => set_if_nonempty(&mut cfg.checkout_success_url, value),
        "checkout_cancel_url" => set_if_nonempty(&mut cfg.checkout_cancel_url, value),
        // Bool/int invalid atau kosong kembali ke default bawaan.
        "midtrans_production" => cfg.midtrans_production = parse_bool(value),
        "paypal_production" => cfg.paypal_production = parse_bool(value),
        "webhook_port" => {
            cfg.webhook_port = value.parse::<u16>().unwrap_or(7780);
        }
        "poll_interval_seconds" => {
            // Asli: minimum 5 detik.
            cfg.poll_interval_seconds = value.parse::<u32>().unwrap_or(15).max(5);
        }
        "default_expiry_seconds" => {
            cfg.default_expiry_seconds = match value.parse::<u32>() {
                Ok(0) | Err(_) => 900,
                Ok(v) => v,
            };
        }
        _ => {} // key tidak dikenal (termasuk *_base_url/order_prefix asli)
    }
}

fn set_if_nonempty(slot: &mut String, value: &str) {
    if !value.is_empty() {
        *slot = value.to_string();
    }
}

/// `1/true/yes/on` = true; selain itu (termasuk `0/false/no/off`,
/// kosong, invalid) = false, sama seperti `ToBool` asli dengan
/// default false.
fn parse_bool(value: &str) -> bool {
    matches!(value, "1" | "true" | "yes" | "on")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |key| map.get(key).cloned()
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "plugin-payment-config-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn defaults_match_example() {
        let cfg = defaults();
        assert_eq!(cfg.provider, Some(Provider::Midtrans));
        assert_eq!(cfg.midtrans_acquirer, "gopay");
        assert!(!cfg.midtrans_production);
        assert!(!cfg.paypal_production);
        assert_eq!(cfg.webhook_bind, "127.0.0.1");
        assert_eq!(cfg.webhook_port, 7780);
        assert_eq!(cfg.webhook_path_midtrans, "/qris/midtrans");
        assert_eq!(cfg.webhook_path_xendit, "/qris/xendit");
        assert_eq!(cfg.webhook_path_paypal, "/payment/paypal");
        assert_eq!(cfg.webhook_path_stripe, "/payment/stripe");
        assert_eq!(cfg.webhook_path_nowpayments, "/payment/nowpayments");
        assert_eq!(cfg.poll_interval_seconds, 15);
        assert_eq!(cfg.default_expiry_seconds, 900);
        assert_eq!(
            cfg.checkout_success_url,
            "https://example.com/payment/success"
        );
        assert_eq!(
            cfg.checkout_cancel_url,
            "https://example.com/payment/cancel"
        );
        assert!(cfg.mock_base.is_empty());
        // Tanpa key apa pun belum ada provider yang siap.
        for p in [
            Provider::Midtrans,
            Provider::Xendit,
            Provider::PayPal,
            Provider::Stripe,
            Provider::NowPayments,
        ] {
            assert!(!cfg.provider_ready(p));
        }
    }

    #[test]
    fn parse_str_reads_all_keys() {
        let mut cfg = defaults();
        parse_str(
            "\
# komentar
; komentar lain
baris-tanpa-sama-dengan
provider = stripe
midtrans_server_key=SB-Mid-server-dummy
midtrans_production=1
midtrans_acquirer=airpay shopee
xendit_secret_key=xnd_dummy
xendit_callback_token=tok-dummy
webhook_bind=0.0.0.0
webhook_port=9999
webhook_path_midtrans=/hook/mid
poll_interval_seconds=30
default_expiry_seconds=600
paypal_client_id=pp-id
paypal_client_secret=pp-secret-dummy
paypal_webhook_id=pp-wh
paypal_production=true
stripe_secret_key=sk_test_dummy
stripe_webhook_secret=whsec_dummy
stripe_payment_method_types=card,link
nowpayments_api_key=np-dummy
nowpayments_ipn_secret=np-ipn-dummy
checkout_success_url=https://toko.example/ok?x=1
checkout_cancel_url=https://toko.example/batal
key_tidak_dikenal=diabaikan
",
            &mut cfg,
        );
        assert_eq!(cfg.provider, Some(Provider::Stripe));
        assert_eq!(cfg.midtrans_server_key, "SB-Mid-server-dummy");
        assert!(cfg.midtrans_production);
        assert_eq!(cfg.midtrans_acquirer, "airpay shopee");
        assert_eq!(cfg.xendit_secret_key, "xnd_dummy");
        assert_eq!(cfg.xendit_callback_token, "tok-dummy");
        assert_eq!(cfg.webhook_bind, "0.0.0.0");
        assert_eq!(cfg.webhook_port, 9999);
        assert_eq!(cfg.webhook_path_midtrans, "/hook/mid");
        assert_eq!(cfg.poll_interval_seconds, 30);
        assert_eq!(cfg.default_expiry_seconds, 600);
        assert_eq!(cfg.paypal_client_id, "pp-id");
        assert_eq!(cfg.paypal_client_secret, "pp-secret-dummy");
        assert_eq!(cfg.paypal_webhook_id, "pp-wh");
        assert!(cfg.paypal_production);
        assert_eq!(cfg.stripe_secret_key, "sk_test_dummy");
        assert_eq!(cfg.stripe_webhook_secret, "whsec_dummy");
        assert_eq!(cfg.stripe_payment_method_types, "card,link");
        assert_eq!(cfg.nowpayments_api_key, "np-dummy");
        assert_eq!(cfg.nowpayments_ipn_secret, "np-ipn-dummy");
        // Nilai boleh mengandung '=' (split di '=' pertama).
        assert_eq!(cfg.checkout_success_url, "https://toko.example/ok?x=1");
        assert_eq!(cfg.checkout_cancel_url, "https://toko.example/batal");
        assert!(cfg.provider_ready(Provider::Stripe));
        assert!(cfg.provider_ready(Provider::PayPal));
    }

    #[test]
    fn precedence_payment_then_qris_then_env() {
        let dir = temp_dir("precedence");
        std::fs::write(
            dir.join("payment.cfg"),
            "provider=xendit\nwebhook_port=8001\npoll_interval_seconds=20\nmidtrans_acquirer=airpay shopee\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("qris.cfg"),
            "webhook_port=8002\npoll_interval_seconds=25\n",
        )
        .unwrap();

        // qris.cfg menimpa payment.cfg; key yang hanya di payment tetap.
        let cfg = load_from_with_env(&dir, env_from(&[]));
        assert_eq!(cfg.provider, Some(Provider::Xendit));
        assert_eq!(cfg.webhook_port, 8002);
        assert_eq!(cfg.poll_interval_seconds, 25);
        assert_eq!(cfg.midtrans_acquirer, "airpay shopee");

        // Env menimpa kedua file (PAY_ saja cukup).
        let cfg = load_from_with_env(&dir, env_from(&[("PAY_WEBHOOK_PORT", "8003")]));
        assert_eq!(cfg.webhook_port, 8003);
        assert_eq!(cfg.poll_interval_seconds, 25);

        // QRIS_ dicek sebelum PAY_ (persis asli) bila keduanya ada.
        let cfg = load_from_with_env(
            &dir,
            env_from(&[("PAY_WEBHOOK_PORT", "8003"), ("QRIS_WEBHOOK_PORT", "8004")]),
        );
        assert_eq!(cfg.webhook_port, 8004);

        // Env kosong diabaikan, nilai file bertahan.
        let cfg = load_from_with_env(&dir, env_from(&[("QRIS_WEBHOOK_PORT", "")]));
        assert_eq!(cfg.webhook_port, 8002);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_files_yield_defaults() {
        let dir = temp_dir("missing");
        let cfg = load_from_with_env(&dir, env_from(&[]));
        assert_eq!(cfg.webhook_port, 7780);
        assert_eq!(cfg.provider, Some(Provider::Midtrans));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mock_base_only_from_pay_env() {
        let dir = temp_dir("mock");
        std::fs::write(dir.join("payment.cfg"), "mock_base=http://dari-file\n").unwrap();
        let cfg = load_from_with_env(&dir, env_from(&[]));
        assert!(cfg.mock_base.is_empty(), "mock_base bukan key file");
        let cfg = load_from_with_env(&dir, env_from(&[("QRIS_MOCK_BASE", "http://qris-env")]));
        assert!(cfg.mock_base.is_empty(), "hanya PAY_MOCK_BASE");
        let cfg = load_from_with_env(
            &dir,
            env_from(&[("PAY_MOCK_BASE", "http://127.0.0.1:18080")]),
        );
        assert_eq!(cfg.mock_base, "http://127.0.0.1:18080");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_from_reads_real_env() {
        // Satu-satunya test yang menyentuh env proses; test lain memakai
        // load_from_with_env. Var dibersihkan lagi sesudahnya.
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                std::env::remove_var("PAY_MOCK_BASE");
                std::env::remove_var("PAY_WEBHOOK_PORT");
                std::env::remove_var("QRIS_WEBHOOK_PORT");
            }
        }
        let _guard = Guard;
        std::env::remove_var("QRIS_WEBHOOK_PORT");
        std::env::set_var("PAY_MOCK_BASE", "http://127.0.0.1:18081");
        std::env::set_var("PAY_WEBHOOK_PORT", "8123");
        let dir = temp_dir("real-env");
        std::fs::write(dir.join("payment.cfg"), "webhook_port=8001\n").unwrap();
        let cfg = load_from(&dir);
        assert_eq!(cfg.mock_base, "http://127.0.0.1:18081");
        assert_eq!(cfg.webhook_port, 8123);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bool_and_number_parsing() {
        for (text, want) in [
            ("1", true),
            ("true", true),
            ("yes", true),
            ("on", true),
            ("0", false),
            ("false", false),
            ("no", false),
            ("off", false),
            ("", false),
            ("ngawur", false),
        ] {
            let mut cfg = defaults();
            cfg.midtrans_production = !want;
            parse_str(&format!("midtrans_production={text}\n"), &mut cfg);
            assert_eq!(cfg.midtrans_production, want, "bool {text:?}");
        }

        let mut cfg = defaults();
        // Port 0 sah (ephemeral, dipakai test asli).
        parse_str("webhook_port=0\n", &mut cfg);
        assert_eq!(cfg.webhook_port, 0);
        // Invalid / di luar u16 kembali ke 7780.
        parse_str("webhook_port=70000\n", &mut cfg);
        assert_eq!(cfg.webhook_port, 7780);
        parse_str("webhook_port=abc\n", &mut cfg);
        assert_eq!(cfg.webhook_port, 7780);
        // Poll minimum 5, invalid kembali 15.
        parse_str("poll_interval_seconds=1\n", &mut cfg);
        assert_eq!(cfg.poll_interval_seconds, 5);
        parse_str("poll_interval_seconds=abc\n", &mut cfg);
        assert_eq!(cfg.poll_interval_seconds, 15);
        // Expiry 0/invalid kembali 900.
        parse_str("default_expiry_seconds=0\n", &mut cfg);
        assert_eq!(cfg.default_expiry_seconds, 900);
        parse_str("default_expiry_seconds=-5\n", &mut cfg);
        assert_eq!(cfg.default_expiry_seconds, 900);
    }

    #[test]
    fn empty_value_semantics_match_original() {
        let mut cfg = defaults();
        parse_str(
            "midtrans_server_key=key-dummy\nmidtrans_acquirer=airpay shopee\nwebhook_bind=0.0.0.0\nprovider=stripe\n",
            &mut cfg,
        );
        // File override dengan nilai kosong: string berpenjaga bertahan,
        // secret kosong mengosongkan, provider kosong balik Midtrans.
        parse_str(
            "midtrans_server_key=\nmidtrans_acquirer=\nwebhook_bind=\nprovider=\n",
            &mut cfg,
        );
        assert!(cfg.midtrans_server_key.is_empty());
        assert_eq!(cfg.midtrans_acquirer, "airpay shopee");
        assert_eq!(cfg.webhook_bind, "0.0.0.0");
        assert_eq!(cfg.provider, Some(Provider::Midtrans));
    }

    #[test]
    fn provider_names() {
        for (text, want) in [
            ("midtrans", Provider::Midtrans),
            ("xendit", Provider::Xendit),
            ("paypal", Provider::PayPal),
            ("stripe", Provider::Stripe),
            ("nowpayments", Provider::NowPayments),
            ("ngawur", Provider::Midtrans),
        ] {
            let mut cfg = defaults();
            parse_str(&format!("provider={text}\n"), &mut cfg);
            assert_eq!(cfg.provider, Some(want), "provider {text}");
        }
    }
}
