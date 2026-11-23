use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pf_native_link::{client, hub, server};

fn free_addr() -> SocketAddr {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}

fn exercise_native(
    hub_addr: SocketAddr,
    token: Vec<u8>,
    direct: bool,
    relay_data_port: u16,
) -> [u8; 32] {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let echo_addr = echo.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let (n, src) = echo.recv_from(&mut buf).unwrap();
            echo.send_to(&buf[..n], src).unwrap();
        }
    });

    let mut identity = [0u8; 32];
    getrandom::getrandom(&mut identity).unwrap();
    let gate_port = free_addr().port();
    let gate_addr = if hub_addr.ip().is_loopback() {
        SocketAddr::from((Ipv4Addr::LOCALHOST, gate_port))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, gate_port))
    };
    let data_gate_addr = if hub_addr.ip().is_loopback() {
        free_addr()
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, free_addr().port()))
    };
    let data_target_port = data_gate_addr.port();
    let gate_token = token.clone();
    thread::spawn(move || {
        server::run_server(server::ServerConfig {
            listen: gate_addr,
            data_listen: data_gate_addr,
            register: Some(server::RegisterConfig {
                relays: vec![hub_addr],
                public_key: identity,
                token: Some(gate_token),
                data_port: Some(relay_data_port),
            }),
            quic_target: echo_addr,
            data_target: echo_addr,
        })
        .unwrap();
    });

    let client_server = if direct {
        let directory = std::env::var("PUNKTFUNK_TEST_DIRECTORY").unwrap();
        let id = pf_native_link::identity::device_id(&identity);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(device) = pf_native_link::directory::lookup(&directory, &id) {
                if let Some(endpoint) = device.endpoint {
                    break endpoint.parse::<SocketAddr>().unwrap();
                }
            }
            assert!(
                Instant::now() < deadline,
                "direct endpoint was not published"
            );
            thread::sleep(Duration::from_millis(50));
        }
    } else {
        hub_addr
    };
    let stop = Arc::new(AtomicBool::new(false));
    let client_stop = stop.clone();
    let client_addr = free_addr();
    let client_data_addr = free_addr();
    let client_worker = thread::spawn(move || {
        client::run_client_stoppable(
            client::ClientConfig {
                server: client_server,
                coordination: Some(hub_addr),
                retarget: None,
                target: identity,
                listen_quic: client_addr,
                listen_data: client_data_addr,
                data_target_port,
                relay_data_port,
            },
            client_stop,
        )
        .unwrap();
    });

    let app = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    app.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let response = loop {
        assert!(
            Instant::now() < deadline,
            "native relay did not return the echo"
        );
        app.send_to(b"native-through-the-hub", client_addr).unwrap();
        let mut buf = [0u8; 2048];
        match app.recv_from(&mut buf) {
            Ok((n, src)) => {
                assert_eq!(src, client_addr);
                if buf[..n].starts_with(pf_native_link::punch::PUNCH_MAGIC)
                    || buf[..n].starts_with(pf_native_link::punch::REQUEST_MAGIC)
                    || buf[..n].starts_with(pf_native_link::native::BIND_MAGIC)
                {
                    continue;
                }
                break buf[..n].to_vec();
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::ConnectionReset =>
            {
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => panic!("native echo: {e}"),
        }
    };
    assert_eq!(response, b"native-through-the-hub");

    let data_app = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    data_app
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let data_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            Instant::now() < data_deadline,
            "native data relay did not return the echo"
        );
        data_app.send_to(b"native-data", client_data_addr).unwrap();
        let mut buf = [0u8; 2048];
        match data_app.recv_from(&mut buf) {
            Ok((n, _)) if buf[..n] == *b"native-data" => break,
            Ok(_) => {}
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("native data echo: {e}"),
        }
    }
    stop.store(true, Ordering::SeqCst);
    client_worker.join().unwrap();
    identity
}

#[test]
fn native_peers_exchange_udp_through_relay() {
    let token = b"test-hub-token".to_vec();
    let hub_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let hub_addr = hub_sock.local_addr().unwrap();
    let hub_token = token.clone();
    let directory_store = Arc::new(std::sync::Mutex::new(
        pf_native_link::directory::Directory::default(),
    ));
    let hub_directory = directory_store.clone();
    thread::spawn(move || {
        hub::serve_hub(
            hub_sock,
            hub::HubOpts {
                token: Some(hub_token),
                directory: Some(hub_directory),
                rate: 20,
                max_hosts: 8,
                admin: None,
                admin_token: None,
            },
        )
    });
    let http_addr = {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap()
    };
    thread::spawn(move || {
        pf_native_link::directory::serve_with_store(http_addr, directory_store).unwrap()
    });
    std::env::set_var("PUNKTFUNK_TEST_DIRECTORY", format!("http://{http_addr}"));
    let data_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let data_addr = data_sock.local_addr().unwrap();
    let data_token = token.clone();
    thread::spawn(move || {
        hub::serve_hub(
            data_sock,
            hub::HubOpts {
                token: Some(data_token),
                directory: None,
                rate: 20,
                max_hosts: 8,
                admin: None,
                admin_token: None,
            },
        )
    });
    exercise_native(hub_addr, token, true, data_addr.port());
}

#[test]
#[ignore = "requires a deployed hub; set PUNKTFUNK_TEST_HUB and PUNKTFUNK_TEST_HUB_TOKEN"]
fn deployed_native_hub_relays_or_punches() {
    let hub_addr = std::env::var("PUNKTFUNK_TEST_HUB")
        .expect("PUNKTFUNK_TEST_HUB")
        .parse()
        .expect("valid hub address");
    let token = std::env::var("PUNKTFUNK_TEST_HUB_TOKEN")
        .expect("PUNKTFUNK_TEST_HUB_TOKEN")
        .into_bytes();
    let direct = std::env::var_os("PUNKTFUNK_TEST_DIRECT").is_some();
    let identity = exercise_native(
        hub_addr,
        token,
        direct,
        pf_native_link::native::RELAY_DATA_PORT,
    );
    if let Ok(directory) = std::env::var("PUNKTFUNK_TEST_DIRECTORY") {
        let id = pf_native_link::identity::device_id(&identity);
        let device = pf_native_link::directory::lookup(&directory, &id).unwrap();
        assert!(
            device.endpoint.is_some(),
            "hub did not publish the direct endpoint"
        );
    }
}
