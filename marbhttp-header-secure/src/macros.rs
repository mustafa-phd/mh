//! Hidden compatibility macros exported for sibling workspace crates.
//!
//! These macros are kept strictly for backwards compatibility with downstream
//! crates in this workspace (`marbhttp-header`, `marbhttp-body*`, `marbhttp-h2`,
//! `marbhttp-h3`). Internal modules of `marbhttp-header-secure` are written in
//! plain, idiomatic Rust without macro obfuscation.

#[doc(hidden)]
#[macro_export]
macro_rules! compact_items {
    ($($i:item)*) => {
        $($i)*
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $err:expr) => {
        if !($cond) {
            return Err($err);
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! bail_if {
    ($cond:expr, $err:expr) => {
        if $cond {
            return Err($err);
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! doc_struct {
    ($(#[$m:meta])* pub struct $name:ident { $($f:ident: $t:ty => $d:literal;)* }) => {
        $(#[$m])*
        pub struct $name {
            $(#[doc = $d] pub $f: $t,)*
        }
    };
    ($(#[$meta:meta])* pub struct $name:ident { $($fdoc:literal => $fvis:vis $f:ident: $ft:ty),* $(,)? }) => {
        $(#[$meta])*
        pub struct $name {
            $(#[doc = $fdoc] $fvis $f: $ft,)*
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! doc_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($v:ident $(($($t:ty),*))? => $d:literal;)* }) => {
        $(#[$m])*
        pub enum $name {
            $(#[doc = $d] $v $(($($t),*))?,)*
        }
    };
    ($(#[$meta:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($vdoc:literal => $(#[$vmeta:meta])* $var:ident $({ $($fdoc:literal => $f:ident: $ft:ty),* $(,)? })? $(($($tt:ty),*))?;)* }) => {
        $(#[$meta])*
        pub enum $name $(<$lt>)? {
            $(#[doc = $vdoc] $(#[$vmeta])* $var $({ $(#[doc = $fdoc] $f: $ft,)* })? $(($($tt,)*))?,)*
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! pub_consts {
    ($($doc:literal => $name:ident: $ty:ty = $val:expr;)*) => {
        $(#[doc = $doc] pub const $name: $ty = $val;)*
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! impl_default {
    ($ty:ty => $expr:expr) => {
        impl Default for $ty {
            #[inline]
            fn default() -> Self {
                $expr
            }
        }
    };
    ($($ty:ty => $expr:expr;)+) => {
        $(
            impl Default for $ty {
                #[inline]
                fn default() -> Self {
                    $expr
                }
            }
        )+
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! doc_struct_enum {
    ($(#[$m:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($var:ident => $vdoc:literal { $($field:ident: $ty:ty => $fdoc:literal,)* })* }) => {
        $(#[$m])*
        pub enum $name $(<$lt>)? {
            $(#[doc = $vdoc] $var { $(#[doc = $fdoc] $field: $ty,)* },)*
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! pub_getters {
    () => {};
    ($(#[$a:meta])* const $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc]
        $(#[$a])*
        pub const fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty {
            $body
        }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc]
        $(#[$a])*
        pub fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty {
            $body
        }
        $crate::pub_getters!($($rest)*);
    };
    ($($doc:literal => $vis:vis fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)+) => {
        $(
            #[doc = $doc]
            #[inline]
            $vis fn $name(&$this $(, $arg: $aty)*) -> $ret {
                $($body)*
            }
        )+
    };
    ($($doc:literal => $vis:vis const fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)+) => {
        $(
            #[doc = $doc]
            #[inline]
            $vis const fn $name(&$this $(, $arg: $aty)*) -> $ret {
                $($body)*
            }
        )+
    };
    ($($doc:literal => $vis:vis fn $name:ident(&mut $this:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? { $($body:tt)* };)+) => {
        $(
            #[doc = $doc]
            #[inline]
            $vis fn $name(&mut $this $(, $arg: $aty)*) $(-> $ret)? {
                $($body)*
            }
        )+
    };
}
