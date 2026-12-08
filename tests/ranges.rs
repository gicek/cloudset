//! Ranged reads on every provider: `open` once, then one request per range, against the in-memory servers.

mod common;

use cloudset::synology::{self, SignIn};
use cloudset::testing::oauth::MemoryCloud;
use cloudset::testing::synology::{LAN_ADDRESS, MemorySynology};
use cloudset::testing::{BASE, MemoryDav};
use cloudset::{BoxOperation, Client, CloudError, Connection, Endpoint, FileHandle, Limits, Precondition, RemotePath, Transport};
use common::{PROVIDERS, SCOPES, path};

const AUTH: &str = "Basic YWxpY2U6cHc="; // alice:pw
const DATA: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// One server of any kind, so that the same checks run against all of them.
enum Server {
    Dav(Box<MemoryDav>),
    Cloud(Box<MemoryCloud>),
    Synology(Box<MemorySynology>),
}

struct Fixture {
    name: String,
    server: Server,
    client: Client,
    /// Where the server keeps the client's `Docs/data.bin`.
    stored: String,
}

impl Fixture {
    fn run<T>(&mut self, make: impl FnOnce(&Client) -> BoxOperation<T>) -> Result<T, CloudError> {
        let mut operation = make(&self.client);
        let mut renewed = None;
        let result = match &mut self.server {
            Server::Dav(server) => cloudset::run_with_updates(operation.as_mut(), |request| server.handle(request), |c| renewed = Some(c)),
            Server::Cloud(server) => {
                cloudset::run_with_updates(operation.as_mut(), |request| server.handle(request), |c| renewed = Some(c))
            }
            Server::Synology(server) => {
                cloudset::run_with_updates(operation.as_mut(), |request| server.handle(request), |c| renewed = Some(c))
            }
        };
        if let Some(connection) = renewed {
            self.client = self.client.with_connection(connection);
        }
        result
    }

    fn requests(&self) -> usize {
        match &self.server {
            Server::Dav(server) => server.requests.len(),
            Server::Cloud(server) => server.requests.len(),
            Server::Synology(server) => server.requests.len(),
        }
    }

    /// Replaces the file as another device would.
    fn put_external(&mut self, data: &[u8]) {
        match &mut self.server {
            Server::Dav(server) => server.put_external(&self.stored, data),
            Server::Cloud(server) => server.put_external(&self.stored, data),
            Server::Synology(server) => server.put_external(&self.stored, data),
        }
    }

    fn ignore_ranges(&mut self) {
        match &mut self.server {
            Server::Dav(server) => server.ignore_ranges = true,
            Server::Cloud(server) => server.ignore_ranges = true,
            Server::Synology(server) => server.ignore_ranges = true,
        }
    }

    fn open(&mut self) -> FileHandle {
        self.run(|client| client.open(path("Docs/data.bin"))).unwrap().expect("the file exists")
    }

    /// The bytes of a range read that had no reason to renew the handle.
    fn range(&mut self, file: &FileHandle, offset: u64, len: usize) -> Result<Vec<u8>, CloudError> {
        self.run(|client| client.read_range(file, offset, len)).map(|range| {
            assert_eq!(range.handle, None, "{}: the handle is still good", self.name);
            range.data
        })
    }
}

/// Every provider (the OAuth ones once per access scope) with `Docs/data.bin` holding [`DATA`].
fn fixtures(limits: Limits) -> Vec<Fixture> {
    let config = common::config().with_limits(limits);
    let mut fixtures = Vec::new();

    let endpoint = Endpoint::parse(BASE, Transport::RequireHttps).unwrap();
    let client = Client::new(Connection::webdav(endpoint, "alice", "pw"), config.clone());
    fixtures.push(Fixture {
        name: "WebDAV".into(),
        server: Server::Dav(Box::new(MemoryDav::new(AUTH))),
        client,
        stored: "Docs/data.bin".into(),
    });

    for provider in PROVIDERS {
        for access in SCOPES {
            let mut server = MemoryCloud::new(provider);
            let client = common::sign_in(&mut server, access, &config);
            let stored = server.storage_path("Docs/data.bin");
            fixtures.push(Fixture { name: format!("{provider:?} {access:?}"), server: Server::Cloud(Box::new(server)), client, stored });
        }
    }

    let mut server = MemorySynology::new(synology::quickconnect::Region::Global);
    let sign_in = SignIn::new(Endpoint::parse(LAN_ADDRESS, Transport::RequireHttps).unwrap(), path("home"), "alice", "secret");
    let mut operation = synology::sign_in(sign_in, &config);
    let connection = cloudset::run(operation.as_mut(), |request| server.handle(request)).unwrap().value;
    let client = Client::new(connection, config);
    fixtures.push(Fixture {
        name: "Synology".into(),
        server: Server::Synology(Box::new(server)),
        client,
        stored: "home/Docs/data.bin".into(),
    });

    for fixture in &mut fixtures {
        fixture.run(|client| client.create_dir(path("Docs"))).unwrap();
        fixture.run(|client| client.write(path("Docs/data.bin"), DATA.to_vec(), Precondition::None)).unwrap();
    }
    fixtures
}

#[test]
fn each_range_is_one_request_for_exactly_those_bytes() {
    for mut fixture in fixtures(Limits::default()) {
        let name = fixture.name.clone();
        let file = fixture.open();
        assert_eq!((file.entry().path.to_string(), file.entry().size), ("Docs/data.bin".to_owned(), Some(DATA.len() as u64)), "{name}");
        assert!(!format!("{file:?}").contains("http"), "{name}: a handle's Debug output shows no download link");

        let before = fixture.requests();
        assert_eq!(fixture.range(&file, 0, 10).unwrap(), &DATA[..10], "{name}");
        assert_eq!(fixture.range(&file, 10, 5).unwrap(), &DATA[10..15], "{name}");
        assert_eq!(fixture.range(&file, 30, 100).unwrap(), &DATA[30..], "{name}: cut at the end of the file");
        assert_eq!(fixture.range(&file, 0, DATA.len()).unwrap(), DATA, "{name}");
        assert_eq!(fixture.range(&file, 0, 1).unwrap(), &DATA[..1], "{name}: the first byte alone");
        assert_eq!(fixture.range(&file, 35, 1).unwrap(), &DATA[35..], "{name}: the last byte alone");
        assert_eq!(fixture.requests() - before, 6, "{name}: one request per range, without looking the file up again");

        let before = fixture.requests();
        assert_eq!(fixture.range(&file, DATA.len() as u64, 10).unwrap(), b"", "{name}: at the end");
        assert_eq!(fixture.range(&file, 1_000, 10).unwrap(), b"", "{name}: past the end");
        assert_eq!(fixture.range(&file, 3, 0).unwrap(), b"", "{name}: nothing asked for");
        assert_eq!(fixture.requests(), before, "{name}: nothing to fetch, nothing sent");
    }
}

#[test]
fn ranges_respect_the_body_limit() {
    for mut fixture in fixtures(Limits::default().with_max_body_bytes(4096)) {
        let file = fixture.open();
        let before = fixture.requests();
        assert_eq!(fixture.range(&file, 0, 4097), Err(CloudError::TooLarge), "{}", fixture.name);
        assert_eq!(fixture.requests(), before, "{}: refused before anything is sent", fixture.name);
        assert_eq!(fixture.range(&file, 0, 4096).unwrap(), DATA, "{}", fixture.name);
    }
}

#[test]
fn missing_files_directories_and_the_root_have_no_handle() {
    for mut fixture in fixtures(Limits::default()) {
        let name = fixture.name.clone();
        assert_eq!(fixture.run(|client| client.open(path("Docs/missing.bin"))).unwrap(), None, "{name}");
        assert_eq!(fixture.run(|client| client.open(path("Missing/data.bin"))).unwrap(), None, "{name}");
        assert_eq!(fixture.run(|client| client.open(path("Docs"))), Err(CloudError::InvalidResponse("expected a file")), "{name}");
        assert_eq!(fixture.run(|client| client.open(RemotePath::root())), Err(CloudError::InvalidPath), "{name}");
    }
}

#[test]
fn a_replaced_file_makes_the_handle_stale() {
    for mut fixture in fixtures(Limits::default()) {
        let name = fixture.name.clone();
        let file = fixture.open();
        // Another size: every provider notices, from the total a partial response names.
        fixture.put_external(b"a much longer file than the one that was opened, written by another device");
        assert_eq!(fixture.range(&file, 0, 10), Err(CloudError::StaleHandle), "{name}");
        fixture.put_external(b"short");
        assert_eq!(fixture.range(&file, 0, 4), Err(CloudError::StaleHandle), "{name}");
        assert_eq!(fixture.range(&file, 20, 4), Err(CloudError::StaleHandle), "{name}: the range is now past the end");

        let reopened = fixture.open();
        assert_ne!(reopened.entry(), file.entry(), "{name}: the entry tells that the contents changed");
        assert_eq!(fixture.range(&reopened, 0, 10).unwrap(), b"short", "{name}");
    }
}

#[test]
fn a_rewrite_of_the_same_size_is_noticed_where_versions_are_checked() {
    for mut fixture in fixtures(Limits::default()) {
        let name = fixture.name.clone();
        let file = fixture.open();
        let rewritten: Vec<u8> = DATA.iter().rev().copied().collect();
        fixture.put_external(&rewritten);
        let checked = name == "WebDAV" || name.starts_with("Dropbox");
        match fixture.range(&file, 0, 4) {
            Err(CloudError::StaleHandle) => assert!(checked, "{name}"),
            Ok(data) => assert!(!checked && data == rewritten[..4], "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn weak_etags_are_not_sent_as_conditions() {
    let mut fixtures = fixtures(Limits::default());
    let fixture = &mut fixtures[0];
    let Server::Dav(server) = &mut fixture.server else { panic!("WebDAV comes first") };
    server.weak_etags = true;
    let file = fixture.open();
    assert!(file.entry().revision.as_ref().unwrap().as_str().starts_with("W/"));
    assert_eq!(fixture.range(&file, 2, 3).unwrap(), &DATA[2..5]);
    let Server::Dav(server) = &fixture.server else { unreachable!() };
    assert_eq!(server.requests.last().unwrap().header("If-Match"), None);
    assert_eq!(server.requests.last().unwrap().header("Range"), Some("bytes=2-4"));
}

#[test]
fn a_server_that_ignores_ranges_is_refused() {
    for mut fixture in fixtures(Limits::default()) {
        let file = fixture.open();
        fixture.ignore_ranges();
        assert_eq!(fixture.range(&file, 4, 4), Err(CloudError::UnsupportedRange), "{}", fixture.name);
    }
}

#[test]
fn a_deleted_file_is_reported() {
    for mut fixture in fixtures(Limits::default()) {
        let name = fixture.name.clone();
        let file = fixture.open();
        fixture.run(|client| client.delete(path("Docs/data.bin"))).unwrap();
        assert_eq!(fixture.range(&file, 0, 4), Err(CloudError::NotFound), "{name}");
        assert_eq!(fixture.run(|client| client.open(path("Docs/data.bin"))).unwrap(), None, "{name}");
    }
}

#[test]
fn an_expired_onedrive_link_is_renewed_within_the_read() {
    for mut fixture in fixtures(Limits::default()).into_iter().filter(|fixture| fixture.name.starts_with("OneDrive")) {
        let file = fixture.open();
        let Server::Cloud(server) = &mut fixture.server else { unreachable!() };
        server.expire_download_urls();

        let before = fixture.requests();
        let range = fixture.run(|client| client.read_range(&file, 0, 4)).unwrap();
        assert_eq!(range.data, &DATA[..4]);
        assert_eq!(fixture.requests() - before, 3, "the refused link, the metadata, the new link");
        let renewed = range.handle.expect("a handle with the new link");
        assert_eq!(renewed.entry(), file.entry(), "the same version of the file");
        assert_ne!(renewed, file);

        let before = fixture.requests();
        assert_eq!(fixture.range(&renewed, 4, 4).unwrap(), &DATA[4..8]);
        assert_eq!(fixture.requests() - before, 1, "the renewed handle reads with one request again");

        // The link expired and the file was replaced: there is no new link for the version the handle names.
        let Server::Cloud(server) = &mut fixture.server else { unreachable!() };
        server.expire_download_urls();
        let rewritten: Vec<u8> = DATA.iter().rev().copied().collect();
        fixture.put_external(&rewritten);
        assert_eq!(fixture.range(&renewed, 0, 4), Err(CloudError::StaleHandle));
    }
}

#[test]
fn the_first_byte_is_read_from_servers_that_misread_its_range() {
    let mut fixtures = fixtures(Limits::default());
    let fixture = &mut fixtures[0];
    let Server::Dav(server) = &mut fixture.server else { panic!("WebDAV comes first") };
    server.sabre_ranges = true;
    let file = fixture.open();
    assert_eq!(fixture.range(&file, 0, 1).unwrap(), &DATA[..1]);
    let Server::Dav(server) = &fixture.server else { unreachable!() };
    assert_eq!(server.requests.last().unwrap().header("Range"), Some("bytes=0-1"), "never bytes=0-0");
    assert_eq!(fixture.range(&file, 0, 2).unwrap(), &DATA[..2]);
    assert_eq!(fixture.range(&file, 1, 1).unwrap(), &DATA[1..2]);
}

#[test]
fn expired_sign_ins_are_renewed_within_the_read() {
    for mut fixture in fixtures(Limits::default()) {
        let name = fixture.name.clone();
        let file = fixture.open();
        let before = fixture.client.connection().clone();
        match &mut fixture.server {
            Server::Dav(_) => continue,
            Server::Cloud(server) => server.expire_access_token(),
            Server::Synology(server) => server.expire_sessions(),
        }
        assert_eq!(fixture.range(&file, 4, 4).unwrap(), &DATA[4..8], "{name}");
        // OneDrive reads the pre-signed link, which needs no token.
        assert_eq!(fixture.client.connection() == &before, name.starts_with("OneDrive"), "{name}: the renewed connection is handed back");
        assert_eq!(fixture.range(&file, 8, 4).unwrap(), &DATA[8..12], "{name}");
    }
}

#[test]
fn a_handle_of_another_provider_is_stale() {
    let mut fixtures = fixtures(Limits::default());
    let webdav = fixtures[0].open();
    for fixture in fixtures.iter_mut().filter(|fixture| fixture.name.starts_with("OneDrive") || fixture.name.starts_with("GoogleDrive")) {
        assert_eq!(fixture.range(&webdav, 0, 4), Err(CloudError::StaleHandle), "{}", fixture.name);
    }
}
