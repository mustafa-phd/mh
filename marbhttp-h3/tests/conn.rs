extern crate alloc;

#[path = "common/bidi.rs"]
mod bidi;
mod common;
#[path = "common/frame.rs"]
mod frame;
#[path = "common/hdrs.rs"]
mod hdrs;
#[path = "common/settings.rs"]
mod settings;
#[path = "common/uni.rs"]
mod uni;
#[path = "common/uni_bytes.rs"]
mod uni_bytes;

#[path = "domains/p1_guards.rs"]
mod p1_guards;
#[path = "domains/suite.rs"]
mod suite;
#[path = "domains/wave16e_guards.rs"]
mod wave16e_guards;
#[path = "domains/wave18e_guards.rs"]
mod wave18e_guards;
#[path = "domains/wave26d_guards.rs"]
mod wave26d_guards;
