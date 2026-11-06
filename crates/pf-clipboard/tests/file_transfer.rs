//! Loopback integration test for the bulk file transfer: a real QUIC pair with the
//! production accept handler, no display/driver stack. Upload lands on the (relocated)
//! desktop with dedup; list and download are served from the outgoing dir only.

use yunhuan_core::quic::{endpoint, filestream as fs};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_list_download_roundtrip() {
    let home = std::env::temp_dir().join(format!("yh-xfer-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("YUNHUAN_TRANSFER_HOME", &home)
    };
    // Host endpoint: accept file streams on one connection, route by kind like the
    // clipboard session does.
    let server = endpoint::server("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    let accept = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming");
        let conn = incoming.await.expect("host connect");
        loop {
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                break;
            };
            tokio::spawn(async move {
                match yunhuan_core::quic::clipstream::read_stream_header(&mut recv).await {
                    Ok(k) if k == fs::FILE_STREAM_KIND => {
                        pf_clipboard::host::files::handle_stream(send, recv).await;
                    }
                    _ => {
                        let _ = send.reset(yunhuan_core::quic::clipstream::cancelled_code());
                    }
                }
            });
        }
    });
    let client = endpoint::client_insecure().unwrap();
    let conn = client.connect(addr, "punktfunk").unwrap().await.unwrap();

    // 1) Upload a small file: status OK and the bytes land on the desktop.
    {
        let (mut send, mut recv) = fs::open_op(&conn, fs::OP_UPLOAD).await.unwrap();
        fs::write_name(&mut send, "hello.txt").await.unwrap();
        let body = b"hello world";
        fs::write_u64(&mut send, body.len() as u64).await.unwrap();
        send.write_all(body).await.unwrap();
        let _ = send.finish();
        let status = fs::read_status(&mut recv).await.unwrap();
        assert_eq!(status, fs::STATUS_OK);
        assert_eq!(std::fs::read(home.join("hello.txt")).unwrap(), body);
    }
    // 2) Same name again: deduped to "hello (1).txt".
    {
        let (mut send, mut recv) = fs::open_op(&conn, fs::OP_UPLOAD).await.unwrap();
        fs::write_name(&mut send, "hello.txt").await.unwrap();
        fs::write_u64(&mut send, 2u64).await.unwrap();
        send.write_all(b"hi").await.unwrap();
        let _ = send.finish();
        assert_eq!(fs::read_status(&mut recv).await.unwrap(), fs::STATUS_OK);
        assert_eq!(std::fs::read(home.join("hello (1).txt")).unwrap(), b"hi");
    }
    // Exercise the same body size as the installer that exposed the remote failure.
    {
        let (mut send, mut recv) = fs::open_op(&conn, fs::OP_UPLOAD).await.unwrap();
        fs::write_name(&mut send, "large-installer.exe").await.unwrap();
        let size = 43_643_496u64;
        fs::write_u64(&mut send, size).await.unwrap();
        let buf = vec![0x5au8; fs::CHUNK];
        let mut left = size;
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            send.write_all(&buf[..want]).await.unwrap();
            left -= want as u64;
        }
        let _ = send.finish();
        assert_eq!(fs::read_status(&mut recv).await.unwrap(), fs::STATUS_OK);
        assert_eq!(
            std::fs::metadata(home.join("large-installer.exe")).unwrap().len(),
            size
        );
    }
    // Seed the outgoing dir only after the uploads: the first upload must create a
    // previously missing desktop directory itself.
    let out = home.join("dianman-outgoing");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("seed.txt"), b"seed-body").unwrap();

    // 3) List: the uploaded files are NOT in the outgoing dir; only the seed is.
    {
        let (mut send, mut recv) = fs::open_op(&conn, fs::OP_LIST).await.unwrap();
        let _ = send.finish();
        let mut count = [0u8; 4];
        recv.read_exact(&mut count).await.unwrap();
        let count = u32::from_le_bytes(count);
        assert_eq!(count, 1, "only the seeded file is downloadable");
        let name = fs::read_name(&mut recv).await.unwrap();
        assert_eq!(name, "seed.txt");
        let size = fs::read_u64(&mut recv).await.unwrap();
        assert_eq!(size, 9);
    }
    // 4) Download the seed: status OK, body matches.
    {
        let (mut send, mut recv) = fs::open_op(&conn, fs::OP_DOWNLOAD).await.unwrap();
        fs::write_name(&mut send, "seed.txt").await.unwrap();
        let _ = send.finish();
        assert_eq!(fs::read_status(&mut recv).await.unwrap(), fs::STATUS_OK);
        let size = fs::read_u64(&mut recv).await.unwrap();
        let mut body = vec![0u8; size as usize];
        recv.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"seed-body");
    }
    // 5) Traversal is refused outright.
    {
        let (mut send, mut recv) = fs::open_op(&conn, fs::OP_DOWNLOAD).await.unwrap();
        fs::write_name(&mut send, "../hello.txt").await.unwrap();
        let _ = send.finish();
        assert_eq!(
            fs::read_status(&mut recv).await.unwrap(),
            fs::STATUS_FORBIDDEN
        );
    }

    drop(conn);
    accept.abort();
    let _ = std::fs::remove_dir_all(&home);
}
