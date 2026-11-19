//! Each zone's batch guest fixes that zone's leg program key, so it builds after the leg
//! guests. The keys reach the guests' `env!("LEG_KEY_A")` and `env!("LEG_KEY_B")` through
//! the environment of their cargo build.
fn main() {
    for (var, id) in [
        ("LEG_KEY_A", methods::LEG_A_ID),
        ("LEG_KEY_B", methods::LEG_B_ID),
    ] {
        let key: String = id
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .map(|b| format!("{b:02x}"))
            .collect();
        // SAFETY: the build script is single-threaded at this point.
        unsafe { std::env::set_var(var, key) };
    }
    risc0_build::embed_methods();
}
