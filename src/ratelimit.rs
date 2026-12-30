use axol::{Result, http::StatusCode};
use once_cell::sync::Lazy;
use std::{net::IpAddr, num::NonZeroU32, time::Duration};

use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DashMapStateStore};

use crate::CONFIG;

type Limiter<T = IpAddr> = RateLimiter<T, DashMapStateStore<T>, DefaultClock>;

static LIMITER_LOGIN: Lazy<Limiter> = Lazy::new(|| {
    let seconds = Duration::from_secs(CONFIG.advanced.login_ratelimit_seconds);
    let burst = NonZeroU32::new(CONFIG.advanced.login_ratelimit_max_burst).expect("Non-zero login ratelimit burst");
    RateLimiter::keyed(Quota::with_period(seconds).expect("Non-zero login ratelimit seconds").allow_burst(burst))
});

static LIMITER_ADMIN: Lazy<Limiter> = Lazy::new(|| {
    let seconds = Duration::from_secs(CONFIG.advanced.admin_ratelimit_seconds);
    let burst = NonZeroU32::new(CONFIG.advanced.admin_ratelimit_max_burst).expect("Non-zero admin ratelimit burst");
    RateLimiter::keyed(Quota::with_period(seconds).expect("Non-zero admin ratelimit seconds").allow_burst(burst))
});

static LIMITER_UNAUTHENTICATED: Lazy<Limiter> = Lazy::new(|| {
    let seconds = Duration::from_secs(CONFIG.advanced.unauthenticated_ratelimit_seconds);
    let burst = NonZeroU32::new(CONFIG.advanced.unauthenticated_ratelimit_max_burst).expect("Non-zero unauthenticated ratelimit burst");
    RateLimiter::keyed(Quota::with_period(seconds).expect("Non-zero unauthenticated ratelimit seconds").allow_burst(burst))
});

/// For what anyone can call without an account, and that sends mail, writes to the database or
/// answers questions about an account. Password checks use [`check_limit_login`].
pub fn check_limit_unauthenticated(ip: &IpAddr) -> Result<()> {
    match LIMITER_UNAUTHENTICATED.check_key(ip) {
        Ok(_) => Ok(()),
        Err(_e) => {
            err_code!("Too many requests", StatusCode::TooManyRequests);
        }
    }
}

pub fn check_limit_login(ip: &IpAddr) -> Result<()> {
    match LIMITER_LOGIN.check_key(ip) {
        Ok(_) => Ok(()),
        Err(_e) => {
            err_code!("Too many login requests", StatusCode::TooManyRequests);
        }
    }
}

pub fn check_limit_admin(ip: &IpAddr) -> Result<()> {
    match LIMITER_ADMIN.check_key(ip) {
        Ok(_) => Ok(()),
        Err(_e) => {
            err_code!("Too many admin requests", StatusCode::TooManyRequests);
        }
    }
}
