pub mod alternet_link;
pub mod connect_uri;
pub mod crdt;
pub mod crypto;
pub mod dm;
pub mod double_ratchet;
pub mod file_transfer;
pub mod governance;
pub mod identity;
pub mod mailbox;
pub mod nat;
pub mod network;
pub mod onion;
pub mod plugin;
pub mod pow;
pub mod socks5;
pub mod spam;
pub mod transfer;
pub mod x3dh;

pub fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_thread_ids(true)
        .with_target(false)
        .try_init();
}

pub fn calculate_system_capacity() -> u32 {
    use sysinfo::System;
    let Ok(mut sys) = System::new_all() else {
        return 0;
    };
    sys.refresh_all();
    let memory_gb = sys.total_memory() / (1024 * 1024 * 1024);
    let cpu_cores = sys.cpus().len() as u64;

    // Score based on cores and memory (e.g. 8 cores + 16GB = 24 score)
    // Mobile phones will generally have lower score or can be forced to 0
    (memory_gb + cpu_cores) as u32
}
pub mod storage;
pub mod traffic;
pub use libp2p;
pub use libp2p_community_tor;
pub mod secure_storage;
