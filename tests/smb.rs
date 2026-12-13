//! SMB protocol and opt-in interoperability checks.
#![cfg(feature = "smb")]
use cloudset::{CloudError, Precondition, RemotePath, Revision, smb::*};

#[test]
fn memory_negotiation() {
    let config = SmbConnection::new("nas", "test", "secret", "").unwrap();
    assert!(!format!("{config:?}").contains("secret"));
    let mut driver = SmbDriver::new(|transport| SmbClient::connect(config, transport)).unwrap();
    assert!(matches!(driver.advance(Some(vec![])), Err(CloudError::OutOfOrder)));
    let SmbStep::Send(packet) = driver.advance(None).unwrap() else { panic!("expected negotiate") };
    assert_eq!(&packet[..4], b"\xfeSMB");
    assert_eq!(&packet[100..108], &[16, 2, 0, 3, 2, 3, 17, 3]);
    assert!(matches!(driver.advance(None), Err(CloudError::OutOfOrder)));
    assert!(matches!(driver.advance(Some(vec![0; 64])), Ok(SmbStep::Done(Err(_)))));
    assert!(matches!(driver.advance(None), Err(CloudError::OutOfOrder)));
}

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
    let data: Vec<_> = (0..150000).map(|i| (i % 251) as u8).collect();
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
    assert_eq!(client.read_range(&handle, 149990, 40).await?.data, &data[149990..]);
    assert_eq!(client.read_range(&handle, 65530, 70000).await?.data, &data[65530..135530]);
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
    client.rename(path, dest.clone()).await?;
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
    assert!(client.list(RemotePath::root()).await?.iter().any(|e| e.path == share && e.is_dir));
    client.list(share.clone()).await?;
    client.reconnect(TokioTcpTransport::connect(config.endpoint()).await?).await?;
    client.list(share).await?;
    client.revoke().await?;
    Ok(())
}

#[cfg(feature = "testing")]
#[tokio::test]
async fn lost_transport() {
    let mut peer = cloudset::testing::smb::MemorySmb::default();
    peer.push(Err(std::io::ErrorKind::BrokenPipe.into()));
    let config = SmbConnection::new("nas", "user", "password", "").unwrap();
    assert!(matches!(SmbClient::connect(config, &mut peer).await, Err(CloudError::InvalidConnection)));
    assert_eq!(peer.sent(), 1);
}

#[test]
fn encryption_refuses_legacy_dialects() {
    let config = SmbConnection::new("nas", "user", "password", "").unwrap().require_encryption();
    let mut driver = SmbDriver::new(|transport| SmbClient::connect(config, transport)).unwrap();
    let SmbStep::Send(packet) = driver.advance(None).unwrap() else { panic!("expected negotiate") };
    assert_eq!(&packet[66..68], &3u16.to_le_bytes());
    assert_eq!(&packet[100..106], &[0, 3, 2, 3, 17, 3]);
}
