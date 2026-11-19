//! Guests build with the local `risc0` toolchain (`rzup`), not RISC Zero's docker builder, so
//! image IDs are those of this toolchain and host, not reproducible ones.
fn main() {
    risc0_build::embed_methods();
}
