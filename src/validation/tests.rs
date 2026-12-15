use super::*;
use crate::i18n::t;
use crate::i18n::{Locale, with_locale};

#[test]
fn ssh_username_requires_ascii_letter_and_bounded_length() {
    for name in ["a0Z", "Z_1.a-9", &"a".repeat(40)] {
        assert_eq!(validate_ssh_username(name), Ok(()));
    }
    for name in ["", "ab", "0ab", "用户a", "a:b", "a b", &"a".repeat(41)] {
        assert!(validate_ssh_username(name).is_err(), "{name:?}");
    }
}

#[test]
fn label_counts_characters_after_trimming() {
    let label = "公钥".repeat(40);
    assert_eq!(validate_label(&format!("  {label}  ")), Ok(label));
    assert_eq!(validate_label(" 甲 "), Ok("甲".into()));
    for label in ["", " \t ", "甲\n乙", "a\0b", &"甲".repeat(81)] {
        assert!(validate_label(label).is_err());
    }
}

#[test]
fn target_slug_reserves_the_login_separator() {
    for slug in ["a", "0", "a-b_9.0", &"9".repeat(63)] {
        assert_eq!(validate_target_slug(slug), Ok(()));
    }
    for slug in [
        "",
        ".a",
        "a_",
        "-1",
        "a-",
        "a:b",
        "aBc",
        "a/b",
        "a中b",
        &"a".repeat(64),
    ] {
        assert!(validate_target_slug(slug).is_err(), "{slug:?}");
    }
}

#[test]
fn target_patterns_allow_only_slugs_and_the_full_wildcard() {
    assert!(validate_target_pattern("*").is_ok());
    assert!(validate_target_pattern("demo-1").is_ok());
    assert!(validate_target_slug("*").is_err());
    for locale in [Locale::En, Locale::Zh] {
        with_locale(locale, || {
            for pattern in ["", "demo*", "**", "A", "a:b"] {
                let err = validate_target_pattern(pattern).unwrap_err();
                assert!(err.contains(t("target slug", "目标标识")));
            }
        });
    }
}

#[test]
fn host_accepts_only_bare_addresses_and_dns_names() {
    for host in [
        "localhost",
        "Git-1.example.org.",
        "127.0.0.1",
        "::1",
        "2001:db8::7",
    ] {
        assert_eq!(validate_host(host).as_deref(), Ok(host));
    }
    for host in [
        "",
        " foo",
        "foo ",
        "a\tb",
        "foo\0",
        "ssh://a",
        "a/b",
        "u@a",
        "a:22",
        "[::1]:22",
        ":x:",
        "a..b",
        "-a",
        "a-",
        "256.0.0.1",
        &"a".repeat(64),
        &vec!["a".repeat(63); 4].join("."),
    ] {
        assert!(validate_host(host).is_err(), "{host:?}");
    }
}

#[test]
fn port_must_be_nonzero() {
    assert!(validate_port(0).is_err());
    assert_eq!(validate_port(1), Ok(1));
    assert_eq!(validate_port(u16::MAX), Ok(u16::MAX));
}

#[test]
fn remote_username_checks_unicode_whitespace_and_length() {
    for name in ["a", "a@b", &"甲".repeat(64)] {
        assert_eq!(validate_remote_username(name).as_deref(), Ok(name));
    }
    for name in [
        "",
        " a",
        "a b",
        "a\u{3000}b",
        "a\n",
        "a\x7f",
        &"甲".repeat(65),
    ] {
        assert!(validate_remote_username(name).is_err());
    }
}

const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

#[test]
fn public_key_is_canonical_and_matches_openssh_fingerprint() {
    let key = normalize_public_key(&format!(" {PUBLIC_KEY} 开发机 一\r\n")).unwrap();
    assert_eq!(key.public_key, PUBLIC_KEY);
    assert_eq!(key.algorithm, "ssh-ed25519");
    assert_eq!(
        key.fingerprint,
        "SHA256:UCUiLr7Pjs9wFFJMDByLgc3NrtdU344OgUM45wZPcIQ"
    );
    assert_eq!(normalize_public_key(PUBLIC_KEY).unwrap(), key);
}

#[test]
fn invalid_or_multiline_key_has_one_error_message() {
    for input in [
        "",
        " \t",
        "ssh-ed25519 invalid",
        &format!("{PUBLIC_KEY}\n{PUBLIC_KEY}"),
        &format!("{PUBLIC_KEY} 注释\r换行"),
        &format!("\n{PUBLIC_KEY}"),
        &format!("{PUBLIC_KEY}\n\n"),
    ] {
        for (locale, expected) in [
            (
                Locale::En,
                "Enter a valid OpenSSH public key on a single line",
            ),
            (Locale::Zh, "请填写有效的单行 OpenSSH 公钥"),
        ] {
            let error = with_locale(locale, || normalize_public_key(input).unwrap_err());
            assert_eq!(error, expected);
        }
    }
}

#[test]
fn socket_mode_accepts_octal_without_world_write() {
    for mode in ["0600", "600", "0o600"] {
        assert_eq!(parse_socket_mode(mode), Ok(0o600));
    }
    assert_eq!(parse_socket_mode("0"), Ok(0));
    assert_eq!(parse_socket_mode("0775"), Ok(0o775));
    for mode in [
        "", "0o", "08", "0o888", "+600", "-1", " 600", "1000", "4770", "002", "0666", "777",
    ] {
        assert!(parse_socket_mode(mode).is_err(), "{mode}");
    }
}

#[test]
fn github_username_obeys_ascii_and_hyphen_limits() {
    for name in ["a", "7", "0-Alpha", "Bob-42", &"z".repeat(39)] {
        assert_eq!(validate_github_username(name), Ok(()));
    }
    for name in [
        "",
        "用户",
        "a+b",
        "a.b",
        "a_b",
        "a--b",
        "-ab",
        "ab-",
        "a/b",
        &"z".repeat(40),
    ] {
        assert!(validate_github_username(name).is_err(), "{name:?}");
    }
}

#[test]
fn durations_require_units_and_checked_arithmetic() {
    for (input, expected) in [
        ("30s", 30),
        ("15m", 900),
        ("2h", 7200),
        ("7d", 604800),
        ("1w", 604800),
        ("1h30m", 5400),
        ("1w2d3h4m5s", 788645),
    ] {
        assert_eq!(parse_duration_secs(input), Ok(Some(expected)), "{input}");
    }
    for input in ["never", "none"] {
        assert_eq!(parse_duration_secs(input), Ok(None));
    }
    for input in [
        "",
        "0",
        "0s",
        "0m0s",
        "10",
        "m",
        "1h30",
        "1x",
        "-1h",
        "1h 2m",
        "3秒",
        "9223372036854775808s",
        "9223372036854775807w",
        "9223372036854775807s1s",
    ] {
        assert!(parse_duration_secs(input).is_err(), "{input}");
    }
}

#[test]
fn host_keys_accept_keyscan_and_validate_every_line() {
    let ecdsa = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHwf2HMM5TRXvo2SQJjsNkiDD5KqiiNjrGVv3UUh+mMT5RHxiRtOnlqvjhQtBq0VpmpCV/PwUdhOig4vkbqAcEc=";
    let expected = normalize_public_key(PUBLIC_KEY).unwrap();
    for text in [
        PUBLIC_KEY.to_owned(),
        format!("  # banner\r\n\n192.168.1.50 {PUBLIC_KEY} host\n"),
        format!("[h]:2222\t{PUBLIC_KEY}"),
        format!("h {ecdsa}\n# banner\n[h]:2222 {PUBLIC_KEY}"),
        format!("{PUBLIC_KEY}\nh {ecdsa}"),
    ] {
        assert_eq!(parse_host_key_input(&text), Ok(expected.clone()), "{text}");
    }
    assert_eq!(
        parse_host_key_input(&format!("host {ecdsa}"))
            .unwrap()
            .public_key,
        ecdsa
    );
    for text in [
        "",
        "#comment",
        "host ssh-rsa invalid",
        "host",
        &format!("bad\n{PUBLIC_KEY}"),
        &format!("{PUBLIC_KEY}\nhello"),
        &format!("ssh-rsa {PUBLIC_KEY}"),
    ] {
        assert!(parse_host_key_input(text).is_err(), "{text:?}");
    }
}
