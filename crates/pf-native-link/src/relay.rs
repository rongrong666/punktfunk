//! Native relay process composition: one UDP hub, an optional public ID directory, and loopback
//! admin state. Static WG map-table modes are intentionally absent.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread;

use crate::directory::Directory;

pub struct RelayConfig {
    pub hub: Option<SocketAddr>,
    pub hub_token: Option<Vec<u8>>,
    pub hub_rate: u32,
    pub hub_max_hosts: usize,
    pub directory: Option<SocketAddr>,
    pub hub_admin: Option<SocketAddr>,
    pub hub_admin_token: Option<String>,
}

pub fn run(config: RelayConfig) -> io::Result<()> {
    if config.hub.is_none() && config.directory.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no --hub or --directory given",
        ));
    }
    let directory_store = config
        .directory
        .map(|_| Arc::new(Mutex::new(Directory::default())));
    let mut workers = Vec::new();
    if let Some(addr) = config.hub {
        let sock = crate::udp_bind(addr)?;
        let data_sock = crate::udp_bind(SocketAddr::new(
            if addr.is_ipv4() {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            },
            crate::native::RELAY_DATA_PORT,
        ))?;
        let data_opts = crate::hub::HubOpts {
            token: config.hub_token.clone(),
            directory: None,
            rate: config.hub_rate,
            max_hosts: config.hub_max_hosts,
            admin: None,
            admin_token: None,
        };
        workers.push(thread::spawn(move || {
            crate::hub::serve_hub(data_sock, data_opts)
        }));
        let opts = crate::hub::HubOpts {
            token: config.hub_token,
            directory: directory_store.clone(),
            rate: config.hub_rate,
            max_hosts: config.hub_max_hosts,
            admin: config.hub_admin,
            admin_token: config.hub_admin_token,
        };
        workers.push(thread::spawn(move || crate::hub::serve_hub(sock, opts)));
    }
    if let Some(addr) = config.directory {
        let store = directory_store.expect("directory store");
        workers.push(thread::spawn(move || {
            if let Err(e) = crate::directory::serve_with_store(addr, store) {
                eprintln!("[punktfunk-relay] directory stopped: {e}");
            }
        }));
    }
    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}
