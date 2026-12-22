use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::num::NonZeroU16;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tera_rrj_ai_router::RouteConstraints;
use tera_rrj_ai_router::loopback_provider::{
    DispatchError, DlpPolicy, LoopbackPolicy, LoopbackProvider,
};

fn policy(listener: &TcpListener, dlp: DlpPolicy) -> LoopbackPolicy {
    LoopbackPolicy {
        port: NonZeroU16::new(listener.local_addr().unwrap().port()).unwrap(),
        model_id: "gemini-2.5-flash".into(),
        system_prompt: "Analyze the synthetic invoice.".into(),
        dlp,
        max_output_tokens: 32,
        limits: RouteConstraints {
            max_cost_microusd: 1000,
            max_latency_ms: 1500,
            min_quality_score: 0.8,
        },
    }
}

fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn read_request(stream: &mut TcpStream) -> Value {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "POST /v1/chat/completions HTTP/1.1\r\n");
    let mut length = None;
    loop {
        line.clear();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = Some(value.trim().parse::<usize>().unwrap());
        }
    }
    let mut bytes = vec![0; length.unwrap()];
    reader.read_exact(&mut bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn reply(model: &str, content: &str) -> String {
    json!({"model":model,"choices":[{"index":0,"message":{"role":"assistant","content":content},"finish_reason":"stop"}]}).to_string()
}

fn fixture(
    listener: TcpListener,
    status: &'static str,
    headers: String,
    body: String,
    delay: Duration,
) -> JoinHandle<Value> {
    // No unbounded accept if a failing test never dispatches.
    listener.set_nonblocking(true).unwrap();
    thread::spawn(move || {
        let start = Instant::now();
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(3) =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("fixture did not receive request: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        let request = read_request(&mut stream);
        thread::sleep(delay);
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n{headers}\r\n{body}",
            body.len()
        );
        request
    })
}

fn no_connection(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn complete_request_is_scanned_and_real_loopback_response_returned() {
    let local = listener();
    let mut p = policy(&local, DlpPolicy::Redact);
    p.system_prompt = "Policy: password = \"synthetic phrase with spaces\"; instructions".into();
    let provider = LoopbackProvider::new(p).unwrap();
    let worker = fixture(
        local,
        "200 OK",
        String::new(),
        reply("gemini-2.5-flash", "invoice total 42"),
        Duration::ZERO,
    );
    let result = provider
        .dispatch("Invoice body: \"ssn\": \"123-00-4567\", token ghp_SYNTHETIC123")
        .unwrap();
    let body = worker.join().unwrap();
    assert_eq!(body["model"], "gemini-2.5-flash");
    assert_eq!(body["max_tokens"], 32);
    assert_eq!(body["stream"], false);
    assert_eq!(body["messages"][0]["role"], "system");
    assert_eq!(body["messages"][1]["role"], "user");
    assert!(
        body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );
    assert!(
        body["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );
    let serialized = body.to_string();
    for secret in [
        "synthetic phrase with spaces",
        "123-00-4567",
        "ghp_SYNTHETIC123",
    ] {
        assert!(!serialized.contains(secret));
    }
    assert_eq!(result.content, "invoice total 42");
    assert_eq!(result.dlp_matches, 3);
    assert!(!format!("{result:?}").contains("invoice total 42"));
}

#[test]
fn block_policy_prevents_any_connection_for_both_message_roles() {
    let local = listener();
    let mut p = policy(&local, DlpPolicy::Block);
    p.system_prompt =
        "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC\n-----END RSA PRIVATE KEY-----".into();
    assert_eq!(
        LoopbackProvider::new(p)
            .unwrap()
            .dispatch("hello")
            .unwrap_err(),
        DispatchError::PolicyDenied
    );
    let provider = LoopbackProvider::new(policy(&local, DlpPolicy::Block)).unwrap();
    for input in [
        "password: \"phrase with spaces\"",
        "Authorization: Bearer FAKE_TOKEN",
        "key sk-SYNTHETIC",
        "ssn=123-00-4567",
    ] {
        let err = provider.dispatch(input).unwrap_err();
        assert_eq!(err, DispatchError::PolicyDenied);
        assert!(!err.to_string().contains(input));
    }
    no_connection(&local);
}

#[test]
fn invalid_model_and_limits_never_dispatch() {
    let local = listener();
    for model in [
        "surya-layout-v2",
        "local-tesseract-ocr",
        "unknown",
        "gemini-2.5-flash/alias",
    ] {
        let mut p = policy(&local, DlpPolicy::Block);
        p.model_id = model.into();
        assert!(matches!(
            LoopbackProvider::new(p),
            Err(DispatchError::InvalidPolicy)
        ));
    }
    for (cost, latency, quality) in [(1, 1500, 0.8), (1000, 10, 0.8), (1000, 1500, 0.99)] {
        let mut p = policy(&local, DlpPolicy::Block);
        p.limits = RouteConstraints {
            max_cost_microusd: cost,
            max_latency_ms: latency,
            min_quality_score: quality,
        };
        assert_eq!(
            LoopbackProvider::new(p)
                .unwrap()
                .dispatch("hello")
                .unwrap_err(),
            DispatchError::LimitsExceeded
        );
    }
    let provider = LoopbackProvider::new(policy(&local, DlpPolicy::Block)).unwrap();
    assert_eq!(
        provider.dispatch(&"x".repeat(32769)).unwrap_err(),
        DispatchError::InvalidInput
    );
    no_connection(&local);
}

#[test]
fn provider_redirect_is_never_followed() {
    let local = listener();
    let target = listener();
    let provider = LoopbackProvider::new(policy(&local, DlpPolicy::Block)).unwrap();
    let header = format!(
        "Location: http://127.0.0.1:{}/v1/chat/completions\r\n",
        target.local_addr().unwrap().port()
    );
    let worker = fixture(
        local,
        "307 Temporary Redirect",
        header,
        String::new(),
        Duration::ZERO,
    );
    assert_eq!(
        provider.dispatch("hello").unwrap_err(),
        DispatchError::ProviderUnavailable
    );
    worker.join().unwrap();
    no_connection(&target);
}

#[test]
fn malformed_wrong_model_and_oversized_response_rejected() {
    for body in [
        reply("unexpected-model", "hello"),
        "{not JSON}".into(),
        reply("gemini-2.5-flash", &"x".repeat(65537)),
        json!({"model":"gemini-2.5-flash","choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"tool_calls"}]}).to_string(),
    ] {
        let local = listener();
        let provider = LoopbackProvider::new(policy(&local, DlpPolicy::Block)).unwrap();
        let worker = fixture(local,"200 OK",String::new(),body,Duration::ZERO);
        assert_eq!(provider.dispatch("hello").unwrap_err(), DispatchError::InvalidResponse);
        worker.join().unwrap();
    }
}

#[test]
fn deadline_is_enforced_and_output_is_screened() {
    let local = listener();
    let mut p = policy(&local, DlpPolicy::Block);
    p.limits.max_latency_ms = 500;
    let provider = LoopbackProvider::new(p).unwrap();
    let worker = fixture(
        local,
        "200 OK",
        String::new(),
        reply("gemini-2.5-flash", "hello"),
        Duration::from_millis(850),
    );
    let started = Instant::now();
    assert_eq!(
        provider.dispatch("hello").unwrap_err(),
        DispatchError::ProviderUnavailable
    );
    assert!(started.elapsed() < Duration::from_millis(800));
    worker.join().unwrap();
    let local = listener();
    let provider = LoopbackProvider::new(policy(&local, DlpPolicy::Block)).unwrap();
    let worker = fixture(
        local,
        "200 OK",
        String::new(),
        reply("gemini-2.5-flash", "password: \"secret words\""),
        Duration::ZERO,
    );
    assert_eq!(
        provider.dispatch("hello").unwrap_err(),
        DispatchError::PolicyDenied
    );
    worker.join().unwrap();
}

#[test]
fn malformed_quoted_secret_is_redacted_to_end_and_no_retry() {
    let local = listener();
    let provider = LoopbackProvider::new(policy(&local, DlpPolicy::Redact)).unwrap();
    let worker = fixture(
        local,
        "500 Internal Server Error",
        String::new(),
        "private upstream error".into(),
        Duration::ZERO,
    );
    let err = provider
        .dispatch("password: \"private, trailing secret")
        .unwrap_err();
    assert_eq!(err, DispatchError::ProviderUnavailable);
    assert!(!err.to_string().contains("private upstream error"));
    let body = worker.join().unwrap();
    assert_eq!(body["messages"][1]["content"], "[REDACTED]");
}

#[test]
fn concurrent_dispatch_is_rejected_before_a_second_connection() {
    use std::sync::Arc;
    let local = listener();
    let provider = Arc::new(LoopbackProvider::new(policy(&local, DlpPolicy::Block)).unwrap());
    let first = Arc::clone(&provider);
    let worker = thread::spawn(move || first.dispatch("hello"));
    local.set_nonblocking(true).unwrap();
    let start = Instant::now();
    let mut stream = loop {
        match local.accept() {
            Ok((stream, _)) => break stream,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(2) =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("fixture did not receive the first request: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    read_request(&mut stream);
    assert_eq!(
        provider.dispatch("second").unwrap_err(),
        DispatchError::Busy
    );
    no_connection(&local);
    let body = reply("gemini-2.5-flash", "first response");
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .unwrap();
    assert_eq!(worker.join().unwrap().unwrap().content, "first response");
}
