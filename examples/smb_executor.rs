//! List the configured SMB root using a caller-owned blocking TCP socket.
use cloudset::{
    RemotePath,
    smb::{SmbClient, SmbConnection, SmbDriver, SmbStep},
};
use std::{
    env,
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = SmbConnection::new(
        &env::var("SMB_HOST")?,
        &env::var("SMB_USER")?,
        env::var("SMB_PASSWORD")?,
        &env::var("SMB_DOMAIN").unwrap_or_default(),
    )?
    .with_port(env::var("SMB_PORT").unwrap_or_else(|_| "445".into()).parse()?)
    .with_root(&env::var("SMB_ROOT").unwrap_or_default())?;
    // The client has no timers: the socket deadlines bound every exchange.
    let mut socket = TcpStream::connect(config.endpoint())?;
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut driver = SmbDriver::new(|transport| async move {
        let mut client = SmbClient::connect(config, transport).await?;
        for item in client.list(RemotePath::root()).await? {
            println!("{}", item.path);
        }
        client.revoke().await
    });
    let mut response = None;
    loop {
        match driver.advance(response.take())? {
            SmbStep::Send(data) => {
                socket.write_all(&(data.len() as u32).to_be_bytes())?;
                socket.write_all(&data)?;
            }
            SmbStep::Receive => {}
            SmbStep::Done(result) => return Ok(result?),
        }
        let mut header = [0; 4];
        socket.read_exact(&mut header)?;
        if header[0] != 0 {
            return Err("invalid direct TCP frame".into());
        }
        let mut message = vec![0; u32::from_be_bytes(header) as usize];
        socket.read_exact(&mut message)?;
        response = Some(message);
    }
}
