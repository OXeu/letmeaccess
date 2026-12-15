//! Minimal built-in localization: English (default) and Simplified Chinese.
//!
//! Locale precedence: `--lang` flag, then `LETMEACCESS_LANG`, `LC_ALL`,
//! `LC_MESSAGES`, `LANG`, then English.

use std::cell::Cell;
use std::ffi::{CStr, OsString, c_char};
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    En,
    Zh,
}

const AUTO: u8 = 0;
const EN: u8 = 1;
const ZH: u8 = 2;

static PROCESS_LOCALE: AtomicU8 = AtomicU8::new(AUTO);

thread_local! {
    static THREAD_LOCALE: Cell<Option<Locale>> = const { Cell::new(None) };
}

pub fn current() -> Locale {
    if let Some(locale) = THREAD_LOCALE.with(Cell::get) {
        return locale;
    }
    match PROCESS_LOCALE.load(Ordering::Relaxed) {
        EN => Locale::En,
        ZH => Locale::Zh,
        _ => detect_from_env(),
    }
}

pub fn set_locale(locale: Locale) {
    let value = match locale {
        Locale::En => EN,
        Locale::Zh => ZH,
    };
    PROCESS_LOCALE.store(value, Ordering::Relaxed);
}

/// Runs `f` with a thread-local locale override, restoring the previous one afterwards.
pub fn with_locale<T>(locale: Locale, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Locale>);
    impl Drop for Restore {
        fn drop(&mut self) {
            THREAD_LOCALE.with(|cell| cell.set(self.0));
        }
    }
    let _restore = Restore(THREAD_LOCALE.with(|cell| cell.replace(Some(locale))));
    f()
}

#[inline]
pub fn is_zh() -> bool {
    current() == Locale::Zh
}

#[inline]
pub fn t<'a>(en: &'a str, zh: &'a str) -> &'a str {
    if is_zh() { zh } else { en }
}

/// `format!` with an English and a Chinese template sharing the same arguments.
#[macro_export]
macro_rules! tr_fmt {
    ($en:literal, $zh:literal $(, $($arg:tt)*)?) => {
        if $crate::i18n::is_zh() {
            format!($zh $(, $($arg)*)?)
        } else {
            format!($en $(, $($arg)*)?)
        }
    };
}

fn language(raw: &str) -> Option<Locale> {
    let code = raw.split(['.', '@']).next().unwrap().trim();
    match code.split(['-', '_']).next().unwrap() {
        s if s.eq_ignore_ascii_case("zh") => Some(Locale::Zh),
        s if s.eq_ignore_ascii_case("en") => Some(Locale::En),
        _ => None,
    }
}

pub fn parse_explicit(raw: &str) -> Result<Locale, String> {
    language(raw).ok_or_else(|| {
        tr_fmt!(
            "unsupported language {raw:?}; use en or zh",
            "不支持语言 {raw:?}，请使用 en 或 zh"
        )
    })
}

pub fn detect_from_values<'a>(values: impl IntoIterator<Item = Option<&'a str>>) -> Locale {
    values
        .into_iter()
        .flatten()
        .find(|s| !s.trim().is_empty())
        .and_then(language)
        .unwrap_or(Locale::En)
}

pub fn detect_from_env() -> Locale {
    unsafe extern "C" {
        fn getenv(name: *const c_char) -> *const c_char;
    }
    for name in [c"LETMEACCESS_LANG", c"LC_ALL", c"LC_MESSAGES", c"LANG"] {
        // SAFETY: the names are NUL terminated. As for std::env on Unix,
        // callers must not mutate the environment concurrently. Consume the
        // borrowed value before the next libc environment call.
        let ptr = unsafe { getenv(name.as_ptr()) };
        if !ptr.is_null()
            && let Ok(value) = unsafe { CStr::from_ptr(ptr) }.to_str()
            && !value.trim().is_empty()
        {
            return language(value).unwrap_or(Locale::En);
        }
    }
    Locale::En
}

fn locale_from_args(args: &[OsString]) -> Option<Locale> {
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        let Some(arg) = arg.to_str() else { continue };
        if arg == "--" {
            break;
        }
        let value = if arg == "--lang" {
            iter.next().and_then(|value| value.to_str())
        } else {
            arg.strip_prefix("--lang=")
        };
        if let Some(locale) = value.and_then(|value| parse_explicit(value).ok()) {
            return Some(locale);
        }
    }
    None
}

/// Picks the process locale from a `--lang` argument or the environment.
///
/// An invalid `--lang` value is left for the argument parser to report.
pub fn init_from_args(args: &[OsString]) {
    set_locale(locale_from_args(args).unwrap_or_else(detect_from_env));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_languages_accept_common_spellings() {
        for value in ["en", "EN", "en_US.UTF-8", "en-GB"] {
            assert_eq!(parse_explicit(value), Ok(Locale::En), "{value}");
        }
        for value in ["zh", "zh-CN", "zh_CN.UTF-8", " ZH "] {
            assert_eq!(parse_explicit(value), Ok(Locale::Zh), "{value}");
        }
        for value in ["", "fr", "C", "zhx"] {
            assert!(parse_explicit(value).is_err(), "{value}");
        }
    }

    #[test]
    fn detection_uses_first_non_empty_value() {
        let detect = |values: &[Option<&str>]| detect_from_values(values.iter().copied());
        assert_eq!(detect(&[]), Locale::En);
        assert_eq!(detect(&[None, None, None, None]), Locale::En);
        assert_eq!(detect(&[Some("zh"), Some("en_US.UTF-8")]), Locale::Zh);
        assert_eq!(detect(&[Some("en"), Some("zh_CN.UTF-8")]), Locale::En);
        assert_eq!(
            detect(&[Some(""), None, Some(" "), Some("zh_CN")]),
            Locale::Zh
        );
        assert_eq!(detect(&[Some("C"), Some("zh_CN")]), Locale::En);
        assert_eq!(detect(&[Some("POSIX")]), Locale::En);
        assert_eq!(detect(&[Some("zh_CN.UTF-8@x")]), Locale::Zh);
    }

    #[test]
    fn with_locale_nests_and_restores_after_panic() {
        with_locale(Locale::Zh, || {
            assert!(is_zh());
            with_locale(Locale::En, || assert!(!is_zh()));
            assert!(is_zh());
            let result = std::panic::catch_unwind(|| {
                with_locale(Locale::En, || panic!("boom"));
            });
            assert!(result.is_err());
            assert!(is_zh());
        });
    }

    #[test]
    fn translation_helpers_follow_locale() {
        assert_eq!(with_locale(Locale::En, || t("a", "甲")), "a");
        assert_eq!(with_locale(Locale::Zh, || t("a", "甲")), "甲");
        let n = 3;
        assert_eq!(
            with_locale(Locale::En, || tr_fmt!("{n} items", "{n} 项")),
            "3 items"
        );
        assert_eq!(
            with_locale(Locale::Zh, || tr_fmt!("{n} items", "{n} 项")),
            "3 项"
        );
    }

    #[test]
    fn lang_flag_forms_are_recognized() {
        let find = |list: &[&str]| {
            let args: Vec<OsString> = list.iter().map(OsString::from).collect();
            locale_from_args(&args)
        };
        assert_eq!(find(&["x", "--lang", "zh"]), Some(Locale::Zh));
        assert_eq!(find(&["x", "status", "--lang=en"]), Some(Locale::En));
        assert_eq!(find(&["x", "--", "--lang", "zh"]), None);
        assert_eq!(find(&["x", "--lang", "fr"]), None);
        assert_eq!(find(&["x", "status"]), None);
    }
}
