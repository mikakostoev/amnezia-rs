use std::time::Duration;

use utun_proto::power::{
    run_reconnect, ActiveSession, AttemptOutcome, ReconnectPolicy, ReconnectResult, SecretConfig,
    Sleeper, TunnelOptions, K_IOMESSAGE_CAN_SYSTEM_SLEEP, K_IOMESSAGE_SYSTEM_HAS_POWERED_ON,
    K_IOMESSAGE_SYSTEM_WILL_NOT_SLEEP, K_IOMESSAGE_SYSTEM_WILL_POWER_ON,
    K_IOMESSAGE_SYSTEM_WILL_SLEEP,
};

struct RecordingSleeper {
    slept: Vec<Duration>,
    calls: usize,
    stop_after: Option<usize>,
}

impl RecordingSleeper {
    fn new() -> Self {
        Self {
            slept: Vec::new(),
            calls: 0,
            stop_after: None,
        }
    }

    fn stopping_after(calls: usize) -> Self {
        Self {
            slept: Vec::new(),
            calls: 0,
            stop_after: Some(calls),
        }
    }
}

impl Sleeper for RecordingSleeper {
    fn sleep_interruptible(&mut self, dur: Duration, should_stop: &dyn Fn() -> bool) -> bool {
        self.slept.push(dur);
        self.calls += 1;
        if should_stop() {
            return false;
        }
        !self.stop_after.is_some_and(|n| self.calls >= n)
    }
}

#[test]
fn iokit_message_constants_match_sdk() {
    assert_eq!(K_IOMESSAGE_CAN_SYSTEM_SLEEP, 0xe000_0270);
    assert_eq!(K_IOMESSAGE_SYSTEM_WILL_SLEEP, 0xe000_0280);
    assert_eq!(K_IOMESSAGE_SYSTEM_WILL_NOT_SLEEP, 0xe000_0290);
    assert_eq!(K_IOMESSAGE_SYSTEM_HAS_POWERED_ON, 0xe000_0300);
    assert_eq!(K_IOMESSAGE_SYSTEM_WILL_POWER_ON, 0xe000_0320);
}

#[test]
fn default_policy_delays_and_attempts() {
    let policy = ReconnectPolicy::default();
    assert_eq!(policy.max_attempts(), 3);
    assert_eq!(policy.delay_before(0), Some(Duration::from_secs(1)));
    assert_eq!(policy.delay_before(1), Some(Duration::from_secs(3)));
    assert_eq!(policy.delay_before(2), Some(Duration::from_secs(5)));
    assert_eq!(policy.delay_before(3), None);
}

#[test]
fn retries_use_1s_3s_5s_then_give_up() {
    let policy = ReconnectPolicy::default();
    let mut sleeper = RecordingSleeper::new();
    let mut attempts = Vec::new();
    let result = run_reconnect(&policy, &mut sleeper, &|| false, |i| {
        attempts.push(i);
        AttemptOutcome::Failed
    });
    assert_eq!(result, ReconnectResult::Failed);
    assert_eq!(
        sleeper.slept,
        vec![
            Duration::from_secs(1),
            Duration::from_secs(3),
            Duration::from_secs(5)
        ]
    );
    assert_eq!(attempts, vec![0, 1, 2]);
}

#[test]
fn succeeds_on_second_attempt() {
    let policy = ReconnectPolicy::default();
    let mut sleeper = RecordingSleeper::new();
    let mut attempts = Vec::new();
    let result = run_reconnect(&policy, &mut sleeper, &|| false, |i| {
        attempts.push(i);
        if i == 1 {
            AttemptOutcome::Succeeded
        } else {
            AttemptOutcome::Failed
        }
    });
    assert_eq!(result, ReconnectResult::Succeeded(2));
    assert_eq!(
        sleeper.slept,
        vec![Duration::from_secs(1), Duration::from_secs(3)]
    );
    assert_eq!(attempts, vec![0, 1]);
}

#[test]
fn stop_during_first_wait_aborts_without_attempt() {
    let policy = ReconnectPolicy::default();
    let mut sleeper = RecordingSleeper::stopping_after(1);
    let mut attempts = Vec::new();
    let result = run_reconnect(&policy, &mut sleeper, &|| false, |i| {
        attempts.push(i);
        AttemptOutcome::Succeeded
    });
    assert_eq!(result, ReconnectResult::Stopped);
    assert_eq!(sleeper.slept, vec![Duration::from_secs(1)]);
    assert!(attempts.is_empty());
}

#[test]
fn stop_before_start_does_not_sleep_or_attempt() {
    let policy = ReconnectPolicy::default();
    let mut sleeper = RecordingSleeper::new();
    let mut attempts = Vec::new();
    let result = run_reconnect(&policy, &mut sleeper, &|| true, |i| {
        attempts.push(i);
        AttemptOutcome::Succeeded
    });
    assert_eq!(result, ReconnectResult::Stopped);
    assert!(sleeper.slept.is_empty());
    assert!(attempts.is_empty());
}

#[test]
fn fatal_validation_failure_does_not_retry() {
    let policy = ReconnectPolicy::default();
    let mut sleeper = RecordingSleeper::new();
    let mut attempts = Vec::new();
    let result = run_reconnect(&policy, &mut sleeper, &|| false, |i| {
        attempts.push(i);
        AttemptOutcome::Fatal
    });
    assert_eq!(result, ReconnectResult::Failed);
    assert_eq!(attempts, vec![0]);
    assert_eq!(sleeper.slept, vec![Duration::from_secs(1)]);
}

#[test]
fn custom_policy_is_respected() {
    let policy = ReconnectPolicy::new(&[Duration::from_millis(10), Duration::from_millis(20)]);
    assert_eq!(policy.max_attempts(), 2);
    let mut sleeper = RecordingSleeper::new();
    let mut attempts = Vec::new();
    let result = run_reconnect(&policy, &mut sleeper, &|| false, |i| {
        attempts.push(i);
        AttemptOutcome::Failed
    });
    assert_eq!(result, ReconnectResult::Failed);
    assert_eq!(attempts, vec![0, 1]);
    assert_eq!(
        sleeper.slept,
        vec![Duration::from_millis(10), Duration::from_millis(20)]
    );
}

#[test]
fn secret_config_debug_is_redacted() {
    let secret = SecretConfig::new("PrivateKey = synthetic-test-material\n".to_string());
    let debug = format!("{secret:?}");
    assert_eq!(debug, "SecretConfig(<redacted>)");
    assert!(!debug.contains("synthetic"));
    assert!(secret.expose().contains("synthetic-test-material"));
}

#[test]
fn secret_config_zeroizes_bytes_and_wipes() {
    let mut secret = SecretConfig::new("PrivateKey = synthetic-test-material\n".to_string());
    assert!(!secret.expose().is_empty());
    secret.zeroize_in_place();
    assert!(secret.expose().as_bytes().iter().all(|&b| b == 0));
    secret.wipe();
    assert!(secret.expose().is_empty());
    drop(secret);
}

#[test]
fn active_session_zeroizes_retained_config_and_drops() {
    let options = TunnelOptions {
        apply_dns: false,
        skip_routes: true,
        allowed_ips: Some(vec!["192.0.2.0/24".to_string()]),
        profile_name: None,
    };
    let mut session = ActiveSession::new(
        "PrivateKey = synthetic-session-material\n".to_string(),
        options.clone(),
    );
    assert!(session.config_text().contains("synthetic-session-material"));
    assert_eq!(session.options(), &options);

    session.zeroize_in_place();
    assert!(session
        .config_text()
        .as_bytes()
        .iter()
        .all(|&b| b == 0));
    drop(session);
}
