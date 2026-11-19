//! Zone A's batch statement, with zone A's leg program key.
fn main() {
    batch_guest::prove_batch(&deploy::A, deploy::hex(env!("LEG_KEY_A")));
}
