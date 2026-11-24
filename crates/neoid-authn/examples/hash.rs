//! Prints a PHC hash for bootstrapping an account.
//!
//! `cargo run -p neoid-authn --example hash -- 'password'`

fn main() {
    let password = std::env::args().nth(1).expect("password argument");
    println!("{}", neoid_authn::hash_password(&password).expect("hash"));
}
