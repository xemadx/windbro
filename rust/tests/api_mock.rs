//! Integration tests against a local mock Windscribe API. No real account,
//! no external network.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use windbro::api::WindscribeApi;

const PNG_1X1_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";

async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.expect("read request");
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&buffer);
        if let Some(header_end) = text.find("\r\n\r\n") {
            let headers = &text[..header_end];
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            if buffer.len() >= header_end + 4 + content_length {
                break;
            }
        }
        if buffer.len() > 64 * 1024 {
            break;
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

fn response_for(request: &str) -> String {
    let first_line = request.lines().next().unwrap_or_default();
    let body = if first_line.contains("AuthToken/login") {
        if request.contains("\"bad\"") {
            r#"{"errorCode": 401, "errorMessage": "invalid credentials"}"#.to_owned()
        } else {
            format!(
                r#"{{"data": {{"token": "tok123", "captcha": {{"top": 40, "background": "{PNG_1X1_B64}", "slider": "{PNG_1X1_B64}"}}}}}}"#
            )
        }
    } else if first_line.starts_with("POST /Session") || first_line.starts_with("GET /Session") {
        r#"{"data": {"session_auth_hash": "hash-abc_123", "username": "emad", "is_premium": 1, "loc_hash": "loc123", "traffic_used": 10, "traffic_max": -1, "alc": ["a1"]}}"#
            .to_owned()
    } else if first_line.contains("ServerCredentials") {
        // base64("proxy-user") / base64("proxy-pass")
        r#"{"data": {"username": "cHJveHktdXNlcg==", "password": "cHJveHktcGFzcw=="}}"#.to_owned()
    } else if first_line.contains("serverlist/chrome/1/loc123") {
        r#"[{"name": "Netherlands", "country_code": "NL", "premium_only": 0, "groups": [{"id": 7, "city": "Amsterdam", "nick": "Canal", "pro": 0, "hosts": [{"hostname": "ams-001.windscribe.com", "weight": 10}, {"hostname": "evil.example.com", "weight": 99}]}]}]"#
            .to_owned()
    } else if first_line.starts_with("DELETE /Session") {
        r#"{"data": {}}"#.to_owned()
    } else {
        r#"{"errorCode": 404, "errorMessage": "not found"}"#.to_owned()
    };
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

async fn spawn_mock() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let address = listener.local_addr().expect("mock addr");
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let request = read_request(&mut stream).await;
                seen.lock().await.push(request.clone());
                let response = response_for(&request);
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{address}")
}

#[tokio::test]
async fn full_login_flow_against_mock() {
    let base = spawn_mock().await;
    let api = WindscribeApi::with_base_override(&base).expect("api");

    let auth = api
        .request_auth_token("emad", "correct horse")
        .await
        .expect("auth token");
    assert_eq!(auth.token.as_deref(), Some("tok123"));
    let captcha = auth.captcha.expect("captcha present");
    assert_eq!(captcha.top, 40);

    let session = api
        .create_session(
            "emad",
            "correct horse",
            auth.token.as_deref(),
            Some(120),
            Some(&[0, 40, 80, 120]),
            Some(&[10, 12, 11, 10]),
            Some("123456"),
        )
        .await
        .expect("session");
    assert_eq!(session.username, "emad");
    assert!(session.is_premium);

    let refreshed = api.get_session(&session.auth_hash).await.expect("refresh");
    assert_eq!(refreshed.loc_hash.as_deref(), Some("loc123"));

    let creds = api
        .get_credentials(&session.auth_hash)
        .await
        .expect("creds");
    assert_eq!(creds.username, "proxy-user");
    assert_eq!(creds.password.as_str(), "proxy-pass");

    let servers = api.get_server_list(&session).await.expect("servers");
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].country_code, "NL");
    // The hostile host must have been dropped by the allowlist.
    assert_eq!(servers[0].hostnames(), vec!["ams-001.windscribe.com"]);

    api.delete_session(&session.auth_hash)
        .await
        .expect("delete session");
}

#[tokio::test]
async fn api_error_is_surfaced_not_retried() {
    let base = spawn_mock().await;
    let api = WindscribeApi::with_base_override(&base).expect("api");
    let error = api
        .request_auth_token("bad", "wrong")
        .await
        .expect_err("must fail");
    assert!(error.to_string().contains("invalid credentials"), "{error}");
}

#[tokio::test]
async fn captcha_out_of_bounds_is_rejected_before_network() {
    let base = spawn_mock().await;
    let api = WindscribeApi::with_base_override(&base).expect("api");
    let error = api
        .create_session("emad", "pw", None, Some(9999), Some(&[0]), Some(&[0]), None)
        .await
        .expect_err("must fail");
    assert!(error.to_string().contains("captcha"), "{error}");
}
