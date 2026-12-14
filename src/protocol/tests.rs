use std::io::ErrorKind;

use serde_json::{Value, json};

use super::*;

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
const FINGERPRINT: &str = "SHA256:UCUiLr7Pjs9wFFJMDByLgc3NrtdU344OgUM45wZPcIQ";

#[test]
fn request_operations_round_trip() {
    for value in [
        json!({"op":"status"}),
        json!({"op":"gateway_key"}),
        json!({"op":"reload"}),
        json!({"op":"list_users"}),
        json!({"op":"list_keys","username":null}),
        json!({"op":"add_key","username":"dev","label":"开发机","public_key":KEY,"id":"k1"}),
        json!({"op":"remove_key","username":"dev","key":FINGERPRINT}),
        json!({"op":"list_access","username":null}),
        json!({"op":"grant_access","username":"dev","targets":["*","local"],"remote_username":"ops"}),
        json!({"op":"grant_access","username":"dev","targets":["local"],"remote_username":null,"expires_at":123456}),
        json!({"op":"revoke_access","username":"dev","targets":["local"]}),
        json!({"op":"list_targets"}),
        json!({"op":"add_target","slug":"local","host":"::1","port":22,"username":"dev","host_key":KEY}),
        json!({"op":"remove_target","slug":"local"}),
        json!({"op":"test_target","slug":"local"}),
        json!({"op":"verify","username":"dev","public_key":KEY,"target":"local"}),
        json!({"op":"list_sessions"}),
        json!({"op":"kick_sessions","session_id":"s1","username":null,"target":null}),
    ] {
        let request: Request = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&request).unwrap(), value);
        let bytes = serde_json::to_vec(&request).unwrap();
        assert_eq!(serde_json::from_slice::<Request>(&bytes).unwrap(), request);
    }
}

#[test]
fn older_responses_default_missing_grant_fields() {
    let user: UserSummary =
        serde_json::from_value(json!({"username":"dev","key_count":1})).unwrap();
    assert_eq!(user.target_count, 0);
    assert!(user.targets.is_empty());
    let result: VerifyResult =
        serde_json::from_value(json!({"username":"dev","authorized":true})).unwrap();
    let session: SessionView = serde_json::from_value(json!({
        "id":"s1", "username":"dev", "target":"local", "key_id":"k1", "connected_at":1
    }))
    .unwrap();
    assert_eq!(result.remote_username, None);
    assert_eq!(session.remote_username, None);
    for value in [
        serde_json::to_value(result).unwrap(),
        serde_json::to_value(session).unwrap(),
    ] {
        assert!(value.get("remote_username").is_none());
        assert!(value.get("expires_at").is_none());
    }
}

#[test]
fn optional_filters_may_be_omitted() {
    assert_eq!(
        serde_json::from_str::<Request>(r#"{"op":"list_access"}"#).unwrap(),
        Request::ListAccess { username: None }
    );
    assert_eq!(
        serde_json::from_str::<Request>(
            r#"{"op":"grant_access","username":"dev","targets":["*"]}"#
        )
        .unwrap(),
        Request::GrantAccess {
            username: "dev".into(),
            targets: vec!["*".into()],
            expires_at: None,
            remote_username: None
        }
    );
    assert_eq!(
        serde_json::from_str::<Request>(r#"{"op":"kick_sessions"}"#).unwrap(),
        Request::KickSessions {
            session_id: None,
            username: None,
            target: None
        }
    );
    assert!(serde_json::from_str::<Request>(r#"{"op":"remove_key","username":"dev"}"#).is_err());
    assert!(serde_json::from_str::<Request>(r#"{"op":"unknown"}"#).is_err());
}

fn assert_response_round_trip(value: Value) {
    let response: Response = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&response).unwrap(), value);
    let bytes = serde_json::to_vec(&response).unwrap();
    assert_eq!(
        serde_json::from_slice::<Response>(&bytes).unwrap(),
        response
    );
}

#[test]
fn successful_responses_use_a_flat_type_tag_in_data() {
    let key = json!({
        "username":"dev", "id":"k1", "label":"开发机", "algorithm":"ssh-ed25519",
        "public_key":KEY, "fingerprint":FINGERPRINT, "created_at":null
    });
    let target = json!({
        "slug":"local", "host":"::1", "port":22, "username":"dev",
        "host_key":KEY, "host_key_fingerprint":FINGERPRINT
    });
    for data in [
        json!({
            "type":"status", "version":env!("CARGO_PKG_VERSION"), "pid":std::process::id(),
            "listen":"127.0.0.1:2222", "config_path":"gateway.yaml", "socket_path":"gateway.sock",
            "socket_mode":"0600", "gateway_key_fingerprint":FINGERPRINT, "user_count":1,
            "key_count":1, "target_count":1, "active_sessions":1, "loaded_at":1
        }),
        json!({"type":"gateway_key","public_key":KEY,"fingerprint":FINGERPRINT,"algorithm":"ssh-ed25519"}),
        json!({"type":"users","users":[{"username":"dev","key_count":1,"target_count":2,
            "targets":[{"target":"*"},{"target":"local","remote_username":"ops","expires_at":123456}]}]}),
        json!({"type":"access","grants":[{"username":"dev","target":"*"},
            {"username":"dev","target":"local","remote_username":"ops","expires_at":123456}]}),
        json!({"type":"keys","keys":[key]}),
        json!({"type":"key","key":key}),
        json!({"type":"targets","targets":[target]}),
        json!({"type":"target","target":target}),
        json!({
            "type":"target_test", "slug":"local", "reachable":false, "host_key_fingerprint":null,
            "duration_ms":42, "message":"连接超时"
        }),
        json!({
            "type":"verify", "authorized":true, "username":"dev", "target":"local", "key_id":"k1",
            "label":"开发机", "fingerprint":FINGERPRINT, "reason":null, "remote_username":"ops","expires_at":123456
        }),
        json!({
            "type":"sessions", "sessions":[{"id":"s1", "username":"dev", "target":"local",
            "key_id":"k1", "remote_username":"ops","expires_at":123456, "peer_addr":"[::1]:1024", "connected_at":2}]
        }),
        json!({"type":"kicked","count":1,"session_ids":["s1"]}),
    ] {
        assert_response_round_trip(json!({"status":"ok","data":data}));
    }
}

#[test]
fn error_codes_round_trip() {
    for code in [
        "invalid_input",
        "not_found",
        "conflict",
        "config_error",
        "upstream_failed",
        "internal",
    ] {
        assert_response_round_trip(json!({"status":"err","code":code,"message":"请求失败"}));
    }
}

#[tokio::test]
async fn frames_preserve_escaped_newlines_and_stop_at_eof() {
    let response = Response::Err {
        code: ErrorCode::InvalidInput,
        message: "第一行\n第二行".into(),
    };
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &response).await.unwrap();
    write_frame(&mut bytes, &Request::Status).await.unwrap();
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 2);
    let mut reader = bytes.as_slice();
    assert_eq!(read_frame(&mut reader).await.unwrap(), Some(response));
    assert_eq!(
        read_frame(&mut reader).await.unwrap(),
        Some(Request::Status)
    );
    assert_eq!(read_frame::<Request>(&mut reader).await.unwrap(), None);
}

#[tokio::test]
async fn frame_limit_counts_json_bytes_without_delimiter() {
    assert_eq!(MAX_FRAME_BYTES, 1024 * 1024);
    let mut request = Request::RemoveTarget {
        slug: String::new(),
    };
    let overhead = serde_json::to_vec(&request).unwrap().len();
    let remaining = MAX_FRAME_BYTES - overhead;
    request = Request::RemoveTarget {
        slug: "字".repeat(remaining / 3) + &"a".repeat(remaining % 3),
    };
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &request).await.unwrap();
    assert_eq!(bytes.len(), MAX_FRAME_BYTES + 1);
    assert_eq!(
        read_frame(&mut bytes.as_slice()).await.unwrap(),
        Some(request)
    );

    bytes.insert(0, b' ');
    let err = read_frame::<Request>(&mut bytes.as_slice())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    let mut output = Vec::new();
    let oversized = Request::RemoveTarget {
        slug: "a".repeat(remaining + 1),
    };
    let err = write_frame(&mut output, &oversized).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(output.is_empty());
}

#[tokio::test]
async fn malformed_and_truncated_frames_fail() {
    let mut invalid = &b"{\n"[..];
    let err = read_frame::<Request>(&mut invalid).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    let mut truncated = &br#"{"op":"status"}"#[..];
    let err = read_frame::<Request>(&mut truncated).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
}
