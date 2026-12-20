use super::*;
use crate::protocols::imap::syntax::{quoted, utf7_encode};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::sync::Arc;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{Duration, timeout},
};

pub struct ImapSource {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: zeroize::Zeroizing<String>,
    pub folder: String,
}
struct Client<T> {
    reader: BufReader<T>,
    counter: u32,
    limit: usize,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Client<T> {
    async fn line(&mut self) -> Result<String> {
        let mut line = Vec::new();
        let n = timeout(
            Duration::from_secs(60),
            (&mut self.reader)
                .take(16 * 1024 * 1024)
                .read_until(b'\n', &mut line),
        )
        .await??;
        ensure!(
            n > 0 && line.ends_with(b"\r\n"),
            "IMAP connection interrupted"
        );
        line.truncate(n - 2);
        Ok(String::from_utf8_lossy(&line).into_owned())
    }
    async fn command(&mut self, command: &str) -> Result<(Vec<String>, Option<Vec<u8>>)> {
        self.counter += 1;
        let tag = format!("S{}", self.counter);
        timeout(
            Duration::from_secs(15),
            self.reader
                .get_mut()
                .write_all(format!("{tag} {command}\r\n").as_bytes()),
        )
        .await??;
        let mut lines = Vec::new();
        let mut body = None;
        let mut total = 0;
        loop {
            let mut line = self.line().await?;
            let upper = line.to_ascii_uppercase();
            total += line.len();
            ensure!(
                total <= 32 * 1024 * 1024 && lines.len() < 10000,
                "IMAP metadata limit"
            );
            if let Some(reply) = upper.strip_prefix(&format!("{tag} ")) {
                ensure!(
                    reply == "OK" || reply.starts_with("OK "),
                    "Source server declined the command"
                );
                return Ok((lines, body));
            }
            ensure!(!upper.starts_with("* BYE"), "Source server disconnected");
            if let Some((_, literal)) = line.strip_suffix('}').and_then(|v| v.rsplit_once('{')) {
                let n = literal.parse::<usize>()?;
                if command.starts_with("LIST ") && upper.starts_with("* LIST ") {
                    ensure!(n <= 4096, "Folder name is too long");
                    let mut value = vec![0; n];
                    timeout(Duration::from_secs(30), self.reader.read_exact(&mut value)).await??;
                    ensure!(self.line().await?.is_empty(), "Unsupported LIST suffix");
                    line.truncate(line.len() - literal.len() - 2);
                    line.push_str(&quoted(std::str::from_utf8(&value)?));
                    total += n;
                    lines.push(line);
                    continue;
                }
                ensure!(
                    body.is_none() && n <= self.limit && command.starts_with("UID FETCH "),
                    "Unexpected or oversized IMAP literal"
                );
                let mut bytes = vec![0; n];
                timeout(Duration::from_secs(180), self.reader.read_exact(&mut bytes)).await??;
                body = Some(bytes);
            }
            lines.push(line);
        }
    }
    async fn login(&mut self, source: &ImapSource) -> Result<()> {
        ensure!(
            self.line().await?.to_ascii_uppercase().starts_with("* OK"),
            "IMAP greeting required"
        );
        let login = zeroize::Zeroizing::new(format!(
            "LOGIN {} {}",
            quoted(&source.username),
            quoted(&source.password)
        ));
        self.command(&login).await?;
        Ok(())
    }
    async fn select(&mut self, source: &ImapSource) -> Result<u32> {
        self.login(source).await?;
        let (lines, _) = self
            .command(&format!("EXAMINE {}", quoted(&utf7_encode(&source.folder))))
            .await?;
        let value = lines
            .iter()
            .find_map(|line| {
                line.to_ascii_uppercase()
                    .split_once("[UIDVALIDITY ")
                    .and_then(|(_, v)| v.split_once(']'))
                    .and_then(|(v, _)| v.parse::<u32>().ok())
            })
            .context("Source omitted UIDVALIDITY")?;
        Ok(value)
    }
    async fn copy(&mut self, job: &mut Job<'_>, dest: &str) -> Result<()> {
        let start = job.checkpoint + 1;
        let (lines, _) = self.command(&format!("UID SEARCH UID {start}:*")).await?;
        let mut uids = std::collections::BTreeSet::new();
        for line in lines {
            if line.to_ascii_uppercase().starts_with("* SEARCH") {
                for id in line.split_ascii_whitespace().skip(2) {
                    let uid = id.parse::<u32>()?;
                    if i64::from(uid) >= start {
                        uids.insert(uid);
                    }
                }
            }
        }
        for uid in uids {
            let (lines, raw) = self
                .command(&format!(
                    "UID FETCH {uid} (UID FLAGS INTERNALDATE BODY.PEEK[])"
                ))
                .await?;
            let Some(raw) = raw else { continue };
            let text = lines.join(" ").to_ascii_uppercase();
            let found = text
                .split_once("UID ")
                .and_then(|(_, s)| s.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|s| s.parse::<u32>().ok());
            ensure!(found == Some(uid), "Unexpected IMAP message identifier");
            let mut flags = Vec::new();
            if let Some((s, _)) = text
                .split_once("FLAGS (")
                .and_then(|(_, s)| s.split_once(')'))
            {
                for flag in ["\\Seen", "\\Flagged", "\\Answered", "\\Draft"] {
                    if s.split_whitespace().any(|v| v.eq_ignore_ascii_case(flag)) {
                        flags.push(flag.to_owned());
                    }
                }
            }
            let date = text
                .split_once("INTERNALDATE \"")
                .and_then(|(_, s)| s.split_once('"'))
                .and_then(|(v, _)| DateTime::parse_from_str(v, "%e-%b-%Y %H:%M:%S %z").ok())
                .map(|v| v.with_timezone(&Utc));
            job.append(dest, raw, flags, date, i64::from(uid)).await?;
        }
        Ok(())
    }
}
impl ImapSource {
    async fn connect(
        &self,
        limit: usize,
    ) -> Result<(Client<tokio_rustls::client::TlsStream<TcpStream>>, u32)> {
        let mut client = self.open(limit, false).await?;
        let validity = client.select(self).await?;
        Ok((client, validity))
    }
    async fn open(
        &self,
        limit: usize,
        public: bool,
    ) -> Result<Client<tokio_rustls::client::TlsStream<TcpStream>>> {
        ensure!(
            self.port > 0
                && [&self.username, &self.password, &self.folder]
                    .iter()
                    .all(|s| !s.is_empty() && s.len() <= 2048 && !s.chars().any(char::is_control)),
            invalid("Check IMAP account details")
        );
        let host = config::domain(&self.host)?;
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let stream = if public {
            let resolver = hickory_resolver::TokioResolver::builder_tokio()?.build()?;
            let endpoints = crate::transport::public_addresses(&resolver, &host)
                .await?
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, self.port))
                .collect::<Vec<_>>();
            timeout(
                Duration::from_secs(30),
                TcpStream::connect(endpoints.as_slice()),
            )
            .await??
        } else {
            timeout(
                Duration::from_secs(30),
                TcpStream::connect((host.as_str(), self.port)),
            )
            .await??
        };
        let stream = timeout(
            Duration::from_secs(30),
            tokio_rustls::TlsConnector::from(Arc::new(tls))
                .connect(ServerName::try_from(host)?, stream),
        )
        .await??;
        Ok(Client {
            reader: BufReader::new(stream),
            counter: 0,
            limit,
        })
    }
}
#[path = "wizard_imap.rs"]
pub(super) mod wizard_imap;
pub(super) use wizard_imap::{discover, sync};
impl App {
    pub async fn migrate_imap(
        &self,
        actor: &User,
        owner: Uuid,
        source: ImapSource,
        destination: &str,
        resume: Option<Uuid>,
    ) -> Result<Uuid> {
        self.require_admin(actor).await?;
        let folder = config::mailbox_path(destination)?;
        let (mut client, validity) = source.connect(self.config.max_message_bytes).await?;
        let fingerprint = hex::encode(Sha256::digest(serde_json::to_vec(&(
            &source.host,
            source.port,
            &source.username,
            &source.folder,
            validity,
        ))?));
        let mut job = Job::start(
            self,
            actor,
            Some(owner),
            "imap",
            &folder,
            &fingerprint,
            resume,
        )
        .await?;
        let result = async {
            for attempt in 0..3 {
                match client.copy(&mut job, &folder).await {
                    Ok(()) => return Ok(()),
                    Err(e) if attempt == 2 || core::classify_error(&e).is_some() => return Err(e),
                    Err(_) => tokio::time::sleep(Duration::from_secs(2 << attempt)).await,
                }
                let (next, again) = source.connect(self.config.max_message_bytes).await?;
                ensure!(again == validity, "Source UIDVALIDITY changed");
                client = next;
            }
            unreachable!()
        }
        .await;
        job.finish(result).await
    }
}

#[tokio::test]
async fn read_only_source_preserves_literal_and_disallows_oversize() {
    let (socket, other) = tokio::io::duplex(8192);
    let peer = tokio::spawn(async move {
        let mut peer = BufReader::new(other);
        peer.get_mut().write_all(b"* OK source\r\n").await.unwrap();
        for (command, response) in [
            ("S1 LOGIN \"fixture\" \"test\"\r\n", "S1 OK done\r\n"),
            (
                "S2 EXAMINE \"INBOX\"\r\n",
                "* OK [UIDVALIDITY 417] valid\r\nS2 OK done\r\n",
            ),
            (
                "S3 UID SEARCH UID 7:*\r\n",
                "* SEARCH 7 11\r\nS3 OK done\r\n",
            ),
            (
                "S4 UID FETCH 7 (UID FLAGS INTERNALDATE BODY.PEEK[])\r\n",
                "* 1 FETCH (UID 7 FLAGS (\\Seen) BODY[] {8}\r\na\r\nb\r\ncd)\r\nS4 OK done\r\n",
            ),
            (
                "S5 UID FETCH 11 BODY.PEEK[]\r\n",
                "* 2 FETCH (UID 11 BODY[] {1000000000}\r\n",
            ),
        ] {
            let mut line = String::new();
            peer.read_line(&mut line).await.unwrap();
            assert_eq!(line, command);
            peer.get_mut().write_all(response.as_bytes()).await.unwrap();
        }
    });
    let mut client = Client {
        reader: BufReader::new(socket),
        counter: 0,
        limit: 10,
    };
    let source = ImapSource {
        host: "mail.example.test".into(),
        port: 993,
        username: "fixture".into(),
        password: zeroize::Zeroizing::new("test".into()),
        folder: "INBOX".into(),
    };
    assert_eq!(client.select(&source).await.unwrap(), 417);
    assert_eq!(
        client.command("UID SEARCH UID 7:*").await.unwrap().0,
        vec!["* SEARCH 7 11"]
    );
    assert_eq!(
        client
            .command("UID FETCH 7 (UID FLAGS INTERNALDATE BODY.PEEK[])")
            .await
            .unwrap()
            .1
            .unwrap(),
        b"a\r\nb\r\ncd"
    );
    assert!(client.command("UID FETCH 11 BODY.PEEK[]").await.is_err());
    peer.await.unwrap();
}
