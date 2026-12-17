//! SMB client tests: driver sequencing, every operation against the in-memory server, and opt-in live checks.
#![cfg(feature = "smb")]
use cloudset::{CloudError, Precondition, RemotePath, Revision, smb::*};

#[test]
fn memory_negotiation() {
    let config = SmbConnection::new("nas", "test", "secret", "").unwrap();
    assert!(!format!("{config:?}").contains("secret"));
    let mut driver = SmbDriver::new(|transport| SmbClient::connect(config, transport));
    assert!(matches!(driver.advance(Some(vec![])), Err(CloudError::OutOfOrder)));
    let SmbStep::Send(packet) = driver.advance(None).unwrap() else { panic!("expected negotiate") };
    assert_eq!(&packet[..4], b"\xfeSMB");
    assert_eq!(&packet[100..108], &[16, 2, 0, 3, 2, 3, 17, 3]);
    assert!(matches!(driver.advance(None), Err(CloudError::OutOfOrder)));
    assert!(matches!(driver.advance(Some(vec![0; 0x100_0000])), Err(CloudError::TooLarge)));
    assert!(matches!(driver.advance(Some(vec![0; 64])), Ok(SmbStep::Done(Err(_)))));
    assert!(matches!(driver.advance(None), Err(CloudError::OutOfOrder)));
    assert!(matches!(driver.advance(Some(vec![0; 64])), Err(CloudError::OutOfOrder)));
}

#[test]
fn encryption_refuses_legacy_dialects() {
    let config = SmbConnection::new("nas", "user", "password", "").unwrap().require_encryption();
    let mut driver = SmbDriver::new(|transport| SmbClient::connect(config, transport));
    let SmbStep::Send(packet) = driver.advance(None).unwrap() else { panic!("expected negotiate") };
    assert_eq!(&packet[66..68], &3u16.to_le_bytes());
    assert_eq!(&packet[100..106], &[0, 3, 2, 3, 17, 3]);
}

#[test]
fn workflow_waiting_on_something_else_is_out_of_order() {
    let mut driver = SmbDriver::new(|_| std::future::pending::<()>());
    assert!(matches!(driver.advance(None), Err(CloudError::OutOfOrder)));
    assert!(matches!(driver.advance(None), Err(CloudError::OutOfOrder)));
}

#[cfg(feature = "testing")]
mod memory {
    use super::*;
    use cloudset::{
        Limits,
        testing::smb::{Cipher, Command, Credentials, Dialect, Fault, MemoryServer, MemoryTransport, NtStatus, ShareConfig},
    };
    use std::sync::{Arc, Mutex};

    type Server = Arc<Mutex<MemoryServer>>;
    type Client = SmbClient<MemoryTransport>;

    fn server() -> Server {
        configured(MemoryServer::new())
    }

    fn configured(server: MemoryServer) -> Server {
        server
            .with_user(Credentials::new("alice", "secret"))
            .with_share(ShareConfig::disk("public"))
            .with_share(ShareConfig::disk("Média"))
            .with_share(ShareConfig::disk("secure").with_encryption(true))
            .with_file("public", "docs/readme.txt", b"hello")
            .with_file("Média", "音楽/曲.flac", b"music")
            .into_shared()
    }

    fn config(root: &str) -> SmbConnection {
        SmbConnection::new("nas", "alice", "secret", "WORKGROUP").unwrap().with_root(root).unwrap()
    }

    async fn connect(server: &Server, config: SmbConnection) -> Client {
        SmbClient::connect(config, MemoryServer::connect(server)).await.unwrap()
    }

    fn path(text: &str) -> RemotePath {
        RemotePath::parse(text).unwrap()
    }

    fn file(server: &Server, share: &str, name: &str) -> Option<Vec<u8>> {
        server.lock().unwrap().file(share, name)
    }

    #[tokio::test]
    async fn browse_shares_and_roots() {
        let server = server();
        let mut client = connect(&server, config("")).await;
        let root = RemotePath::root();
        let mut shares: Vec<_> = client.list(root.clone()).await.unwrap().into_iter().map(|e| (e.path.to_string(), e.is_dir)).collect();
        shares.sort();
        // IPC$ is not a disk share.
        assert_eq!(shares, [("Média".into(), true), ("public".into(), true), ("secure".into(), true)]);
        assert!(client.stat(root.clone()).await.unwrap().unwrap().is_dir);
        assert!(client.stat(path("public")).await.unwrap().unwrap().is_dir);
        assert_eq!(client.stat(path("missing/file")).await, Ok(None));
        let docs = client.list(path("public")).await.unwrap();
        assert_eq!((docs.len(), docs[0].path.to_string(), docs[0].is_dir), (1, "public/docs".into(), true));
        let music = client.list(path("Média/音楽")).await.unwrap();
        assert_eq!((music[0].path.to_string(), music[0].size), ("Média/音楽/曲.flac".into(), Some(5)));
        assert!(music[0].modified_at.is_some());
        assert_eq!(client.read(path("Média/音楽/曲.flac")).await.unwrap().unwrap().data, b"music");
        // The share requires encryption, which the default policy honours.
        assert_eq!(client.list(path("secure")).await, Ok(vec![]));
        // Only the most recently used share stays connected.
        assert_eq!(server.lock().unwrap().tree_connect_count(), 1);
        for (mutation, target) in [("create_dir", "public"), ("delete", "Média"), ("create_dir", "IPC$/x"), ("delete", "")] {
            let target = if target.is_empty() { root.clone() } else { path(target) };
            let result = if mutation == "delete" { client.delete(target).await } else { client.create_dir(target).await };
            assert_eq!(result, Err(CloudError::InvalidPath));
        }
        assert_eq!(client.list(path("IPC$")).await, Err(CloudError::InvalidPath));
        assert_eq!(client.rename(path("public/docs"), path("Média/docs")).await, Err(CloudError::InvalidPath));
        client.revoke().await.unwrap();
        {
            let state = server.lock().unwrap();
            assert_eq!((state.session_count(), state.tree_connect_count()), (0, 0));
        }

        let mut limited = connect(&server, config("").with_limits(Limits::default().with_max_entries(2))).await;
        assert_eq!(limited.list(root).await, Err(CloudError::TooLarge));
        assert!(limited.stat(path("public/docs")).await.unwrap().is_some());

        for (root, relative) in [("public", "docs/readme.txt"), ("public/docs", "readme.txt")] {
            let mut client = connect(&server, config(root)).await;
            let entry = client.stat(path(relative)).await.unwrap().unwrap();
            assert_eq!((entry.path, entry.size, entry.is_dir), (path(relative), Some(5), false));
            assert!(client.stat(RemotePath::root()).await.unwrap().unwrap().is_dir);
            let listed = client.list(RemotePath::root()).await.unwrap();
            assert!(listed.iter().any(|e| e.path == path(relative.split('/').next().unwrap())));
            assert_eq!(client.delete(RemotePath::root()).await, Err(CloudError::InvalidPath));
        }
        let mut missing = connect(&server, config("nowhere")).await;
        assert_eq!(missing.list(RemotePath::root()).await, Err(CloudError::NotFound));
    }

    #[tokio::test]
    async fn file_operations() {
        let server = server();
        let mut client = connect(&server, config("public")).await;
        let dir = path("dir");
        let name = path("dir/测试 ü.txt");
        let data: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
        assert_eq!(client.stat(dir.clone()).await, Ok(None));
        assert_eq!(client.read(name.clone()).await, Ok(None));
        assert_eq!(client.open(name.clone()).await, Ok(None));
        assert_eq!(client.create_dir(path("missing/child")).await, Err(CloudError::NotFound));
        client.create_dir(dir.clone()).await.unwrap();
        client.create_dir(dir.clone()).await.unwrap();
        assert!(client.stat(dir.clone()).await.unwrap().unwrap().is_dir);

        assert!(client.supports_write_precondition(0, &Precondition::Absent));
        assert!(client.supports_write_precondition(0, &Precondition::None));
        assert!(!client.supports_write_precondition(0, &Precondition::Matches(Revision::new("v"))));
        assert_eq!(
            client.write(name.clone(), vec![1], Precondition::Matches(Revision::new("v"))).await,
            Err(CloudError::UnsupportedPrecondition)
        );
        assert_eq!(client.stat(name.clone()).await, Ok(None));
        let written = client.write(name.clone(), data.clone(), Precondition::Absent).await.unwrap();
        assert_eq!(
            (written.path.clone(), written.size, written.is_dir, written.revision.clone()),
            (name.clone(), Some(150_000), false, None)
        );
        assert_eq!(file(&server, "public", "dir/测试 ü.txt"), Some(data.clone()));
        assert_eq!(client.write(name.clone(), vec![], Precondition::Absent).await, Err(CloudError::PreconditionFailed));
        assert_eq!(file(&server, "public", "dir/测试 ü.txt"), Some(data.clone()));
        assert_eq!(client.stat(name.clone()).await.unwrap(), Some(written.clone()));
        assert_eq!(client.list(dir.clone()).await.unwrap(), vec![written.clone()]);
        let read = client.read(name.clone()).await.unwrap().unwrap();
        assert_eq!((read.entry, read.data), (written, data));

        client.write(name.clone(), b"short".to_vec(), Precondition::None).await.unwrap();
        assert_eq!(file(&server, "public", "dir/测试 ü.txt").as_deref(), Some(&b"short"[..]));
        client.write(path("dir/empty"), vec![], Precondition::None).await.unwrap();
        assert_eq!(client.read(path("dir/empty")).await.unwrap().unwrap().data, b"");

        assert_eq!(client.open(dir.clone()).await, Err(CloudError::InvalidPath));
        assert_eq!(client.open(RemotePath::root()).await, Err(CloudError::InvalidPath));
        assert_eq!(client.read(RemotePath::root()).await, Err(CloudError::InvalidPath));
        assert_eq!(client.read(dir.clone()).await, Err(CloudError::Forbidden));
        assert_eq!(client.list(name.clone()).await, Err(CloudError::Forbidden));
        assert_eq!(client.create_dir(name.clone()).await, Err(CloudError::Forbidden));
        for bad in ["dir/a:b", "dir/a*", "dir/trailing.", "dir/trailing "] {
            assert_eq!(client.write(path(bad), vec![], Precondition::None).await, Err(CloudError::InvalidPath));
        }

        assert_eq!(client.delete(dir.clone()).await, Err(CloudError::Provider { code: 0xc000_0101 }));
        client.delete(name.clone()).await.unwrap();
        client.delete(name.clone()).await.unwrap();
        client.delete(path("dir/empty")).await.unwrap();
        client.delete(dir.clone()).await.unwrap();
        client.delete(path("missing/child")).await.unwrap();
        assert_eq!(client.stat(dir).await, Ok(None));
        assert_eq!(server.lock().unwrap().open_handle_count(), 0);
        client.revoke().await.unwrap();
    }

    #[tokio::test]
    async fn rename_semantics() {
        let server = server();
        let mut client = connect(&server, config("public")).await;
        client.write(path("a"), b"a".to_vec(), Precondition::Absent).await.unwrap();
        client.write(path("b"), b"b".to_vec(), Precondition::Absent).await.unwrap();
        assert_eq!(client.rename(path("a"), path("b")).await, Err(CloudError::PreconditionFailed));
        assert_eq!((file(&server, "public", "a"), file(&server, "public", "b")), (Some(b"a".to_vec()), Some(b"b".to_vec())));
        let moved = client.rename(path("a"), path("docs/a")).await.unwrap();
        assert_eq!((moved.path, moved.size), (path("docs/a"), Some(1)));
        assert_eq!((file(&server, "public", "a"), file(&server, "public", "docs/a")), (None, Some(b"a".to_vec())));
        assert_eq!(client.rename(path("missing"), path("c")).await, Err(CloudError::NotFound));
        assert_eq!(client.rename(path("b"), path("missing/c")).await, Err(CloudError::NotFound));
        let dir = client.rename(path("docs"), path("renamed")).await.unwrap();
        assert!(dir.is_dir);
        assert_eq!(file(&server, "public", "renamed/readme.txt").as_deref(), Some(&b"hello"[..]));
        assert_eq!(client.rename(RemotePath::root(), path("x")).await, Err(CloudError::InvalidPath));
        assert_eq!(client.rename(path("b"), RemotePath::root()).await, Err(CloudError::InvalidPath));
    }

    #[tokio::test]
    async fn ranged_reads_detect_changes() {
        let server = configured(MemoryServer::new().with_max_read_size(4096));
        let data: Vec<u8> = (0..20_000).map(|i| (i % 253) as u8).collect();
        server.lock().unwrap().put_file("public", "big", &data);
        let mut client = connect(&server, config("public")).await;
        let handle = client.open(path("big")).await.unwrap().unwrap();
        assert_eq!(handle.entry().size, Some(20_000));
        assert_eq!(client.read_range(&handle, 0, 10_000).await.unwrap().data, &data[..10_000]);
        assert_eq!(client.read_range(&handle, 4095, 4098).await.unwrap().data, &data[4095..8193]);
        assert_eq!(client.read_range(&handle, 19_990, 40).await.unwrap().data, &data[19_990..]);
        assert!(client.read_range(&handle, 20_000, 1).await.unwrap().data.is_empty());
        assert!(client.read_range(&handle, u64::MAX, 1).await.unwrap().data.is_empty());
        assert!(client.read_range(&handle, 0, 0).await.unwrap().data.is_empty());
        assert_eq!(client.read(path("big")).await.unwrap().unwrap().data, data);

        let mut other = connect(&server, config("public")).await;
        assert_eq!(other.read_range(&handle, 0, 1).await, Err(CloudError::StaleHandle));
        let mut small = connect(&server, config("public").with_limits(Limits::default().with_max_body_bytes(100))).await;
        let small_handle = small.open(path("big")).await.unwrap().unwrap();
        assert_eq!(small.read_range(&small_handle, 0, 101).await, Err(CloudError::TooLarge));
        assert_eq!(small.read_range(&small_handle, 0, 100).await.unwrap().data, &data[..100]);
        assert_eq!(small.read(path("big")).await, Err(CloudError::TooLarge));
        assert_eq!(small.read(path("docs/readme.txt")).await.unwrap().unwrap().data, b"hello");

        server.lock().unwrap().put_file("public", "big", &data[..19_999]);
        assert_eq!(client.read_range(&handle, 0, 1).await, Err(CloudError::StaleHandle));
        let handle = client.open(path("big")).await.unwrap().unwrap();
        client.delete(path("big")).await.unwrap();
        assert_eq!(client.read_range(&handle, 0, 1).await, Err(CloudError::StaleHandle));
        client.write(path("big"), data.clone(), Precondition::Absent).await.unwrap();
        let handle = client.open(path("big")).await.unwrap().unwrap();
        client.reconnect(MemoryServer::connect(&server)).await.unwrap();
        assert_eq!(client.read_range(&handle, 0, 1).await, Err(CloudError::StaleHandle));
        let handle = client.open(path("big")).await.unwrap().unwrap();
        assert_eq!(client.read_range(&handle, 1, 2).await.unwrap().data, &data[1..3]);
    }

    #[tokio::test]
    async fn limits() {
        let server = server();
        let limits = Limits::default().with_max_entries(1).with_max_body_bytes(4).with_upload_chunk_bytes(1000);
        let mut client = connect(&server, config("public").with_limits(limits)).await;
        let data: Vec<u8> = (0..5000).map(|i| i as u8).collect();
        client.write(path("docs/chunked"), data.clone(), Precondition::Absent).await.unwrap();
        assert_eq!(file(&server, "public", "docs/chunked"), Some(data));
        assert_eq!(client.list(path("docs")).await, Err(CloudError::TooLarge));
        assert_eq!(client.read(path("docs/readme.txt")).await, Err(CloudError::TooLarge));
        // Limits leave the session usable.
        assert_eq!(client.list(RemotePath::root()).await.unwrap().len(), 1);
        let mut none = connect(&server, config("public").with_limits(Limits::default().with_max_entries(0))).await;
        assert_eq!(none.list(path("docs")).await, Err(CloudError::TooLarge));
        assert_eq!(none.list(path("empty-dir-missing")).await, Err(CloudError::NotFound));
        none.create_dir(path("empty")).await.unwrap();
        assert_eq!(none.list(path("empty")).await, Ok(vec![]));
        assert_eq!(server.lock().unwrap().open_handle_count(), 0);
    }

    #[tokio::test]
    async fn reconnect_after_transport_failure() {
        let server = server();
        let mut client = connect(&server, config("public")).await;
        server.lock().unwrap().inject(Fault::FailSend);
        assert_eq!(client.read(path("docs/readme.txt")).await, Err(CloudError::InvalidConnection));
        // The session is poisoned: nothing is sent, so even a mutation is known not to have happened.
        assert_eq!(client.write(path("new"), vec![1], Precondition::Absent).await, Err(CloudError::InvalidConnection));
        assert_eq!(file(&server, "public", "new"), None);
        client.reconnect(MemoryServer::connect(&server)).await.unwrap();
        assert_eq!(client.read(path("docs/readme.txt")).await.unwrap().unwrap().data, b"hello");

        // CREATE reached the server but its response was lost.
        server.lock().unwrap().inject(Fault::FailReceive);
        assert_eq!(client.write(path("new"), vec![1], Precondition::Absent).await, Err(CloudError::CommitUnconfirmed));
        assert_eq!(file(&server, "public", "new"), Some(vec![]));
        client.reconnect(MemoryServer::connect(&server)).await.unwrap();
        // A tampered response to a mutation is just as uncertain.
        client.stat(path("new")).await.unwrap();
        server.lock().unwrap().inject(Fault::CorruptSignature);
        assert_eq!(client.delete(path("new")).await, Err(CloudError::CommitUnconfirmed));
        client.reconnect(MemoryServer::connect(&server)).await.unwrap();
        server.lock().unwrap().inject(Fault::CorruptSignature);
        assert_eq!(client.stat(path("docs")).await, Err(CloudError::InvalidResponse("SMB protocol or security negotiation failed")));
        client.reconnect(MemoryServer::connect(&server)).await.unwrap();

        // A failed CLOSE leaves the delete unconfirmed; a refused write is a definite failure.
        server.lock().unwrap().inject(Fault::Status { command: Command::Close, status: NtStatus::INTERNAL_ERROR });
        assert_eq!(client.delete(path("docs/readme.txt")).await, Err(CloudError::CommitUnconfirmed));
        server.lock().unwrap().inject(Fault::Status { command: Command::Write, status: NtStatus::DISK_FULL });
        assert_eq!(client.write(path("full"), vec![1], Precondition::None).await, Err(CloudError::QuotaExceeded));
        server.lock().unwrap().inject(Fault::Status { command: Command::Create, status: NtStatus::ACCESS_DENIED });
        assert_eq!(client.stat(path("docs")).await, Err(CloudError::Forbidden));
        server.lock().unwrap().inject(Fault::Interim(2));
        assert!(client.stat(path("docs")).await.unwrap().unwrap().is_dir);

        // A failed reconnect leaves no usable session behind.
        server.lock().unwrap().inject(Fault::FailSend);
        assert_eq!(client.reconnect(MemoryServer::connect(&server)).await, Err(CloudError::InvalidConnection));
        assert_eq!(client.stat(path("docs")).await, Err(CloudError::InvalidConnection));
        client.reconnect(MemoryServer::connect(&server)).await.unwrap();
        assert!(client.stat(path("docs")).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn authentication_and_encryption() {
        let server = server();
        let wrong = SmbConnection::new("nas", "alice", "wrong", "").unwrap();
        assert_eq!(SmbClient::connect(wrong, MemoryServer::connect(&server)).await.unwrap_err(), CloudError::ReauthRequired);
        server.lock().unwrap().inject(Fault::FailSend);
        assert_eq!(SmbClient::connect(config(""), MemoryServer::connect(&server)).await.unwrap_err(), CloudError::InvalidConnection);

        let transport = MemoryServer::connect(&server);
        let connection = transport.connection();
        let mut client = SmbClient::connect(config("public").require_encryption(), transport).await.unwrap();
        assert_eq!(server.lock().unwrap().negotiated(connection).unwrap().dialect, Dialect::Smb311);
        client.write(path("sealed"), b"x".to_vec(), Precondition::Absent).await.unwrap();
        // Every response must be encrypted, even on a share that does not ask for it.
        server.lock().unwrap().inject(Fault::Unencrypted);
        assert!(matches!(client.stat(path("sealed")).await, Err(CloudError::InvalidResponse(_))));

        let plain = configured(MemoryServer::new().with_ciphers(&[]));
        let refused = SmbClient::connect(config("public").require_encryption(), MemoryServer::connect(&plain)).await;
        assert!(matches!(refused, Err(CloudError::InvalidResponse(_))));
        let mut unencrypted = connect(&plain, config("")).await;
        assert!(unencrypted.stat(path("public/docs")).await.unwrap().is_some());
        assert!(matches!(unencrypted.list(path("secure")).await, Err(CloudError::InvalidResponse(_) | CloudError::Forbidden)));

        let legacy = configured(MemoryServer::new().with_dialects(&[Dialect::Smb210]));
        let refused = SmbClient::connect(config("public").require_encryption(), MemoryServer::connect(&legacy)).await;
        assert!(refused.is_err());
        let mut old = connect(&legacy, config("public")).await;
        assert_eq!(old.read(path("docs/readme.txt")).await.unwrap().unwrap().data, b"hello");

        let encrypted = configured(MemoryServer::new().with_encrypt_data(true).with_ciphers(&[Cipher::Aes256Gcm]));
        let mut client = connect(&encrypted, config("")).await;
        assert_eq!(client.list(RemotePath::root()).await.unwrap().len(), 3);
    }

    #[test]
    fn driver_runs_a_whole_session() {
        let server = server();
        let mut wire = MemoryServer::connect(&server);
        let mut driver = SmbDriver::new(|transport| async move {
            let mut client = SmbClient::connect(config("public"), transport).await?;
            client.write(path("driven"), b"step".to_vec(), Precondition::Absent).await?;
            let listed = client.list(RemotePath::root()).await?;
            client.revoke().await?;
            Ok::<_, CloudError>(listed.len())
        });
        server.lock().unwrap().inject(Fault::Interim(1));
        let (mut sent, mut receives) = (0, 0);
        let mut step = driver.advance(None).unwrap();
        let listed = loop {
            step = match step {
                SmbStep::Send(message) => {
                    sent += 1;
                    wire.send_now(&message).unwrap();
                    assert!(matches!(driver.advance(Some(vec![0; 0x100_0000])), Err(CloudError::TooLarge)));
                    driver.advance(Some(wire.receive_now().unwrap())).unwrap()
                }
                SmbStep::Receive => {
                    receives += 1;
                    driver.advance(Some(wire.receive_now().unwrap())).unwrap()
                }
                SmbStep::Done(result) => break result.unwrap(),
            }
        };
        assert_eq!((listed, receives), (2, 1));
        assert!(sent > 8);
        assert_eq!(file(&server, "public", "driven").as_deref(), Some(&b"step"[..]));
        assert!(matches!(driver.advance(None), Err(CloudError::OutOfOrder)));
    }

    #[tokio::test]
    async fn futures_are_send() {
        fn send<F: Send>(_: F) {}
        let server = server();
        send(SmbClient::connect(config(""), MemoryServer::connect(&server)));
        let mut client = connect(&server, config("public")).await;
        send(client.stat(path("a")));
        send(client.list(path("a")));
        send(client.read(path("a")));
        send(client.write(path("a"), vec![], Precondition::None));
        send(client.create_dir(path("a")));
        send(client.delete(path("a")));
        send(client.rename(path("a"), path("b")));
        send(client.reconnect(MemoryServer::connect(&server)));
        send(client.revoke());
    }
}

#[cfg(feature = "smb-tokio")]
mod live {
    use super::*;

    fn server_config() -> Result<SmbConnection, Box<dyn std::error::Error>> {
        use std::env::var;
        Ok(SmbConnection::new(&var("SMB_HOST")?, &var("SMB_USER")?, var("SMB_PASSWORD")?, &var("SMB_DOMAIN").unwrap_or_default())?
            .with_port(var("SMB_PORT").unwrap_or_else(|_| "445".into()).parse()?))
    }

    #[tokio::test]
    #[ignore = "requires a writable disposable SMB_ROOT"]
    async fn live() -> Result<(), Box<dyn std::error::Error>> {
        use std::env::var;
        let mut config = server_config()?.with_root(&var("SMB_ROOT")?)?;
        if var("SMB_ENCRYPT").is_ok() {
            config = config.require_encryption()
        }
        let transport = TokioTcpTransport::connect(config.endpoint()).await?;
        let mut client = SmbClient::connect(config.clone(), transport).await?;
        let root = RemotePath::root();
        let dir = root.join(&format!("cloudset-test-{}", std::process::id()))?;
        let path = dir.join("测试.txt")?;
        let dest = dir.join("renamed")?;
        let data: Vec<_> = (0..1_500_000).map(|i| (i % 251) as u8).collect();
        assert_eq!(client.delete(root.clone()).await, Err(CloudError::InvalidPath));
        assert!(client.stat(dir.clone()).await?.is_none());
        client.create_dir(dir.clone()).await?;
        client.create_dir(dir.clone()).await?;
        assert!(client.stat(dir.clone()).await?.unwrap().is_dir);
        assert_eq!(client.stat(path.clone()).await?, None);
        assert_eq!(
            client.write(path.clone(), vec![], Precondition::Matches(Revision::new("v"))).await,
            Err(CloudError::UnsupportedPrecondition)
        );
        client.write(path.clone(), data.clone(), Precondition::Absent).await?;
        assert_eq!(client.write(path.clone(), vec![], Precondition::Absent).await, Err(CloudError::PreconditionFailed));
        assert_eq!(client.list(dir.clone()).await?[0].path, path);
        assert_eq!(client.read(path.clone()).await?.unwrap().data, data);
        let handle = client.open(path.clone()).await?.unwrap();
        assert_eq!(client.read_range(&handle, 1_499_990, 40).await?.data, &data[1_499_990..]);
        assert_eq!(client.read_range(&handle, 65530, 1_100_000).await?.data, &data[65530..1_165_530]);
        assert!(client.read_range(&handle, u64::MAX, 1).await?.data.is_empty());
        let small = config.clone().with_limits(cloudset::Limits::default().with_max_body_bytes(32).with_max_entries(0));
        let mut limited = SmbClient::connect(small, TokioTcpTransport::connect(config.endpoint()).await?).await?;
        assert_eq!(limited.list(dir.clone()).await, Err(CloudError::TooLarge));
        assert_eq!(limited.read(path.clone()).await, Err(CloudError::TooLarge));
        limited.revoke().await?;
        client.reconnect(TokioTcpTransport::connect(config.endpoint()).await?).await?;
        assert_eq!(client.read_range(&handle, 0, 1).await, Err(CloudError::StaleHandle));
        let handle = client.open(path.clone()).await?.unwrap();
        client.write(dest.clone(), vec![], Precondition::Absent).await?;
        assert_eq!(client.rename(path.clone(), dest.clone()).await, Err(CloudError::PreconditionFailed));
        client.delete(dest.clone()).await?;
        client.write(path.clone(), vec![1], Precondition::None).await?;
        assert_eq!(client.read_range(&handle, 0, 1).await, Err(CloudError::StaleHandle));
        let sub = dir.join("sub")?;
        client.create_dir(sub.clone()).await?;
        assert!(matches!(client.delete(dir.clone()).await, Err(CloudError::Provider { .. })));
        client.rename(path, sub.join("moved")?).await?;
        client.rename(sub.join("moved")?, dest.clone()).await?;
        client.delete(sub).await?;
        client.delete(dest.clone()).await?;
        client.delete(dest).await?;
        client.delete(dir).await?;
        client.revoke().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a server with share enumeration and concurrent sessions"]
    async fn browse_and_reconnect() -> Result<(), Box<dyn std::error::Error>> {
        use std::env::var;
        let config = server_config()?;
        let mut client = SmbClient::connect(config.clone(), TokioTcpTransport::connect(config.endpoint()).await?).await?;
        let share = RemotePath::root().join(&var("SMB_SHARE")?)?;
        let shares = client.list(RemotePath::root()).await?;
        assert!(shares.iter().any(|e| e.path == share && e.is_dir));
        assert!(!shares.iter().any(|e| e.path.to_string().eq_ignore_ascii_case("IPC$")));
        client.list(share.clone()).await?;
        for other in &shares {
            // Switching shares reconnects the tree; shares the account cannot open are refused, not fatal.
            match client.list(other.path.clone()).await {
                Ok(_) | Err(CloudError::Forbidden | CloudError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        client.reconnect(TokioTcpTransport::connect(config.endpoint()).await?).await?;
        client.list(share).await?;
        client.revoke().await?;
        Ok(())
    }

    #[tokio::test]
    async fn refused_connection() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = std::thread::spawn(move || drop(listener.accept().unwrap()));
        let transport = TokioTcpTransport::connect(addr).await.unwrap();
        let config = SmbConnection::new("127.0.0.1", "user", "password", "").unwrap();
        assert_eq!(SmbClient::connect(config, transport).await.unwrap_err(), CloudError::InvalidConnection);
        accept.join().unwrap();
    }
}
