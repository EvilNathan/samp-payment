//! Kontrak tipe bersama plugin-payment (integrator). Worker slice
//! menulis modulnya melawan tipe ini; jangan ubah tanpa integrator.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Midtrans = 0,
    Xendit = 1,
    PayPal = 2,
    Stripe = 3,
    NowPayments = 4,
}

impl Provider {
    pub fn from_cell(v: i32) -> Option<Self> {
        Some(match v {
            0 => Self::Midtrans,
            1 => Self::Xendit,
            2 => Self::PayPal,
            3 => Self::Stripe,
            4 => Self::NowPayments,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Midtrans => "midtrans",
            Self::Xendit => "xendit",
            Self::PayPal => "paypal",
            Self::Stripe => "stripe",
            Self::NowPayments => "nowpayments",
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "midtrans" => Some(Self::Midtrans),
            "xendit" => Some(Self::Xendit),
            "paypal" => Some(Self::PayPal),
            "stripe" => Some(Self::Stripe),
            "nowpayments" => Some(Self::NowPayments),
            _ => None,
        }
    }
}

/// Status invoice, nilai persis PAY_STATUS_*/QRIS_STATUS_*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    None = 0,
    Pending = 1,
    Paid = 2,
    Expired = 3,
    Cancelled = 4,
    Failed = 5,
    Refunded = 6,
}

impl Status {
    pub fn is_final(self) -> bool {
        !matches!(self, Self::None | Self::Pending)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub provider: Option<Provider>,
    pub midtrans_server_key: String,
    pub midtrans_production: bool,
    pub midtrans_acquirer: String,
    pub xendit_secret_key: String,
    pub xendit_callback_token: String,
    pub webhook_bind: String,
    pub webhook_port: u16,
    pub webhook_path_midtrans: String,
    pub webhook_path_xendit: String,
    pub webhook_path_paypal: String,
    pub webhook_path_stripe: String,
    pub webhook_path_nowpayments: String,
    pub poll_interval_seconds: u32,
    pub default_expiry_seconds: u32,
    pub paypal_client_id: String,
    pub paypal_client_secret: String,
    pub paypal_webhook_id: String,
    pub paypal_production: bool,
    pub stripe_secret_key: String,
    pub stripe_webhook_secret: String,
    pub stripe_payment_method_types: String,
    pub nowpayments_api_key: String,
    pub nowpayments_ipn_secret: String,
    pub checkout_success_url: String,
    pub checkout_cancel_url: String,
    /// Override base URL provider untuk mock test (env PAY_MOCK_BASE).
    pub mock_base: String,
}

impl Config {
    pub fn provider_ready(&self, p: Provider) -> bool {
        match p {
            Provider::Midtrans => !self.midtrans_server_key.is_empty(),
            Provider::Xendit => !self.xendit_secret_key.is_empty(),
            Provider::PayPal => {
                !self.paypal_client_id.is_empty() && !self.paypal_client_secret.is_empty()
            }
            Provider::Stripe => !self.stripe_secret_key.is_empty(),
            Provider::NowPayments => !self.nowpayments_api_key.is_empty(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreateRequest {
    pub player_id: i32,
    pub amount_minor: i64,
    pub currency: String,
    pub provider: Provider,
    pub method: i32,
    pub channel: String,
    pub reference: String,
    pub description: String,
    pub expiry_seconds: u32,
    pub customer_name: String,
    pub customer_email: String,
    pub customer_phone: String,
    pub token_id: String,
    /// Order id yang dibuat plugin (unik), diteruskan ke provider.
    pub order_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct Created {
    pub order_id: String,
    /// PAY_INSTR_*.
    pub instruction_type: i32,
    pub instruction_value: String,
    pub instruction_label: String,
    pub checkout_url: String,
    pub qr_string: String,
    pub qr_url: String,
    /// Id internal provider untuk status/cancel/refund (capture id dll).
    pub provider_ref: String,
}

#[derive(Debug, Clone)]
pub struct StatusUpdate {
    pub status: Status,
    /// Jumlah terbayar minor bila provider melaporkannya.
    pub paid_amount_minor: Option<i64>,
    pub provider_ref: String,
}

/// Transport HTTP sinkron; implementasi nyata di http.rs, mock di test.
pub trait Http: Send + Sync {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> Result<(u16, String), String>;
}

pub type ProviderResult<T> = Result<T, String>;
