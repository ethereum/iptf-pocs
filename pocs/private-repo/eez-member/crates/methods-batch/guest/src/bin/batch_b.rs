//! Zone B's batch statement, with zone B's leg program key.
fn main() {
    batch_guest::prove_batch(&deploy::B, deploy::hex(env!("LEG_KEY_B")));
}
