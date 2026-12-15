// Local message catalogs keep validation and I/O paths independent of wording.
#[macro_export]
macro_rules! messages {
    ($($name:ident $(($($arg:ident),*))? => $en:literal, $zh:literal;)*) => {
        mod msg {
            $( $crate::messages!(@one $name $(($($arg),*))? => $en, $zh);)*
        }
    };
    (@one $name:ident => $en:literal, $zh:literal) => {
        pub(super) fn $name() -> &'static str { $crate::i18n::t($en, $zh) }
    };
    (@one $name:ident ($($arg:ident),*) => $en:literal, $zh:literal) => {
        pub(super) fn $name($($arg: impl std::fmt::Display),*) -> String {
            $crate::tr_fmt!($en, $zh)
        }
    };
}

pub mod channel;
pub mod cli;
pub mod client;
pub mod config;
pub mod control;
pub mod gateway;
pub mod i18n;
pub mod keys;
pub mod protocol;
pub mod state;
pub mod upstream;
pub mod validation;
