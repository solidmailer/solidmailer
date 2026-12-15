//! Long-lived mail sessions must not outlive the credential that opened them.
//! These clients use actual TLS sockets and trust only the fixture certificate.
use super::Fixture;
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use solidmailer::{core::App, management::UserUpdate, net::Wire, protocols, tls::TlsManager};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

struct Servers {
    ports: Vec<u16>,
    tasks: tokio::task::JoinSet<()>,
}
impl Servers {
    async fn start(app: Arc<App>, tls: Arc<TlsManager>) -> Self {
        let mut tasks = tokio::task::JoinSet::new();
        let mut ports = Vec::new();
        for kind in 0..3 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            ports.push(listener.local_addr().unwrap().port());
            let app = app.clone();
            let tls = tls.clone();
            tasks.spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        accepted=listener.accept()=>{
                            let (stream,peer)=accepted.unwrap();let app=app.clone();let tls=tls.clone();
                            connections.spawn(async move {
                                let wire=Wire::plain(stream,peer).upgrade(tls.server_config(false).await).await.unwrap();
                                let _=match kind {
                                    0=>protocols::imap::connection(app,tls,wire).await,
                                    1=>protocols::smtp::connection(app,tls,wire,true).await,
                                    _=>protocols::pop3::connection(app,tls,wire).await,
                                };
                            });
                        }
                        _=connections.join_next(),if !connections.is_empty()=>{}
                    }
                }
            });
        }
        Self { ports, tasks }
    }
    async fn close(mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

struct Client(BufReader<TlsStream<TcpStream>>);
impl Client {
    async fn connect(port: u16, connector: &TlsConnector) -> Self {
        let socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost")
                    .unwrap()
                    .to_owned(),
                socket,
            )
            .await
            .unwrap();
        Self(BufReader::new(tls))
    }
    async fn line(&mut self) -> Option<String> {
        let mut line = String::new();
        let count = tokio::time::timeout(Duration::from_secs(5), self.0.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(line.len() < 65536);
        (count != 0).then_some(line)
    }
    async fn send(&mut self, text: &str) {
        self.0.get_mut().write_all(text.as_bytes()).await.unwrap();
        self.0.get_mut().flush().await.unwrap();
    }
    async fn imap(&mut self, tag: &str, command: &str) -> Vec<String> {
        self.send(&format!("{tag} {command}\r\n")).await;
        let mut lines = Vec::new();
        while let Some(line) = self.line().await {
            let done = line.starts_with(&format!("{tag} ")) || line.starts_with("* BYE ");
            lines.push(line);
            assert!(lines.len() < 128);
            if done {
                break;
            }
        }
        lines
    }
    async fn smtp(&mut self, command: &str) -> Vec<String> {
        self.send(&format!("{command}\r\n")).await;
        let mut lines = Vec::new();
        while let Some(line) = self.line().await {
            let done = line.as_bytes().get(3) != Some(&b'-');
            lines.push(line);
            assert!(lines.len() < 32);
            if done {
                break;
            }
        }
        lines
    }
    async fn pop(&mut self, command: &str) -> Option<String> {
        self.send(&format!("{command}\r\n")).await;
        self.line().await
    }
    async fn imap_login(&mut self, email: &str, password: &str) {
        assert!(self.line().await.unwrap().starts_with("* OK "));
        let auth = STANDARD.encode(format!("\0{email}\0{password}"));
        assert!(
            self.imap("a", &format!("AUTHENTICATE PLAIN {auth}"))
                .await
                .last()
                .unwrap()
                .starts_with("a OK ")
        );
    }
    async fn smtp_login(&mut self, email: &str, password: &str) {
        assert!(self.line().await.unwrap().starts_with("220 "));
        assert!(
            self.smtp("EHLO client.example.test")
                .await
                .last()
                .unwrap()
                .starts_with("250 ")
        );
        let auth = STANDARD.encode(format!("\0{email}\0{password}"));
        assert!(self.smtp(&format!("AUTH PLAIN {auth}")).await[0].starts_with("235 "));
    }
    async fn pop_login(&mut self, email: &str, password: &str) {
        assert!(self.line().await.unwrap().starts_with("+OK "));
        assert!(
            self.pop(&format!("USER {email}"))
                .await
                .unwrap()
                .starts_with("+OK ")
        );
        assert!(
            self.pop(&format!("PASS {password}"))
                .await
                .unwrap()
                .starts_with("+OK ")
        );
    }
    async fn idle_start(&mut self) {
        self.send("i IDLE\r\n").await;
        for _ in 0..32 {
            let line = self.line().await.unwrap();
            if line.starts_with("+ ") {
                return;
            }
            assert!(line.starts_with("* ") && !line.starts_with("* BYE "));
        }
        panic!("IMAP IDLE did not acknowledge a healthy session");
    }
}

fn imap_closed(lines: &[String]) -> bool {
    lines.first().is_some_and(|line| line.starts_with("* BYE "))
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies credential revocation on live SMTP/IMAP/POP3 and IDLE TLS sessions"]
async fn revoked_credentials_close_existing_mail_sessions_without_committing_pop_deletions() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let mut config = fixture.app.config.clone();
    config.database_connections = 1;
    let app = App::open(config).await.unwrap();
    let tls = TlsManager::open(&app.config).await.unwrap();
    let pem = std::fs::read(app.config.data_dir.join("tls/current/certificate.pem")).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(&pem) {
        roots.add(certificate.unwrap()).unwrap();
    }
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let servers = Servers::start(app.clone(), tls).await;
    let inbox = app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let (message, _) = app.append(admin.id, inbox.id, b"From: admin@example.test\r\nSubject: Private revocation marker\r\n\r\nPrivate mail.\r\n".to_vec(), vec![], None).await.unwrap();
    let (credential, password) = app
        .create_app_password(admin.id, "Revoked session")
        .await
        .unwrap();
    let (_, unaffected_password) = app
        .create_app_password(admin.id, "Unaffected session")
        .await
        .unwrap();
    let mut imap = Client::connect(servers.ports[0], &connector).await;
    imap.imap_login(&admin.email, &password).await;
    assert!(
        imap.imap("s", "SELECT INBOX")
            .await
            .last()
            .unwrap()
            .starts_with("s OK ")
    );
    let mut smtp = Client::connect(servers.ports[1], &connector).await;
    smtp.smtp_login(&admin.email, &password).await;
    let mut pending_smtp = Client::connect(servers.ports[1], &connector).await;
    pending_smtp.smtp_login(&admin.email, &password).await;
    assert!(
        pending_smtp
            .smtp(&format!("MAIL FROM:<{}>", admin.email))
            .await[0]
            .starts_with("250 ")
    );
    assert!(
        pending_smtp
            .smtp(&format!("RCPT TO:<{}>", admin.email))
            .await[0]
            .starts_with("250 ")
    );
    assert!(pending_smtp.smtp("DATA").await[0].starts_with("354 "));
    let mut pop = Client::connect(servers.ports[2], &connector).await;
    pop.pop_login(&admin.email, &password).await;
    assert!(pop.pop("DELE 1").await.unwrap().starts_with("+OK "));
    let mut unaffected = Client::connect(servers.ports[0], &connector).await;
    unaffected
        .imap_login(&admin.email, &unaffected_password)
        .await;
    app.remove_app_password(admin.id, credential).await.unwrap();

    let mut violations = Vec::new();
    let fetched = imap.imap("b", "FETCH 1 BODY.PEEK[]").await;
    if !imap_closed(&fetched) {
        violations.push("revoked IMAP credential retained mailbox access");
    }
    let sending = smtp.smtp(&format!("MAIL FROM:<{}>", admin.email)).await;
    if !sending.first().is_some_and(|line| line.starts_with("421 ")) {
        violations.push("revoked SMTP credential retained submission authorization");
    }
    pending_smtp.send("From: admin@example.test\r\nTo: admin@example.test\r\nSubject: Revoked pending DATA\r\n\r\nNever accept this submission.\r\n.\r\n").await;
    if !pending_smtp
        .line()
        .await
        .is_some_and(|line| line.starts_with("421 "))
    {
        violations.push("revoked SMTP credential committed a pending DATA upload");
    }
    let committed = pop.pop("QUIT").await;
    if !committed.is_some_and(|line| line.starts_with("-ERR ")) {
        violations.push("revoked POP3 credential committed pending deletion");
    }
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE owner_id=$1 AND id=$2)")
            .bind(admin.id)
            .bind(message)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    if !exists {
        violations.push("revoked POP3 session destroyed live mail");
    }
    assert!(
        unaffected
            .imap("b", "NOOP")
            .await
            .last()
            .unwrap()
            .starts_with("b OK "),
        "revoking one credential invalidated an unrelated credential"
    );
    drop(imap);
    drop(smtp);
    drop(pending_smtp);
    drop(pop);

    // Neither already authenticated human sessions nor unrelated application
    // credentials may survive the account's password reset.
    let mut human = Client::connect(servers.ports[0], &connector).await;
    human
        .imap_login(&admin.email, &Fixture::setup().mailbox_password)
        .await;
    app.set_password(
        &admin,
        admin.id,
        "replacement human password for test".into(),
    )
    .await
    .unwrap();
    if !imap_closed(&human.imap("b", "NOOP").await) {
        violations.push("primary-password IMAP session survived password reset");
    }
    if !imap_closed(&unaffected.imap("c", "NOOP").await) {
        violations.push("application IMAP session survived password reset");
    }
    drop(human);
    drop(unaffected);
    let mut current = Client::connect(servers.ports[0], &connector).await;
    current
        .imap_login(&admin.email, "replacement human password for test")
        .await;
    assert!(
        current
            .imap("b", "NOOP")
            .await
            .last()
            .unwrap()
            .starts_with("b OK ")
    );
    drop(current);

    let user = app
        .create_user(
            &fixture.operator().await,
            "idle@example.test",
            "Idle user",
            "initial idle test password".into(),
            "user",
            1000000,
        )
        .await
        .unwrap();
    let idle_inbox = app.mailbox_named(user.id, "INBOX").await.unwrap();
    let (credential, password) = app
        .create_app_password(user.id, "Idle revoked session")
        .await
        .unwrap();
    let mut idle = Client::connect(servers.ports[0], &connector).await;
    idle.imap_login(&user.email, &password).await;
    assert!(
        idle.imap("s", "SELECT INBOX")
            .await
            .last()
            .unwrap()
            .starts_with("s OK ")
    );
    idle.idle_start().await;
    app.remove_app_password(user.id, credential).await.unwrap();
    app.append(
        user.id,
        idle_inbox.id,
        b"From: idle@example.test\r\nSubject: After revocation\r\n\r\nPrivate update.\r\n".to_vec(),
        vec![],
        None,
    )
    .await
    .unwrap();
    let notification = tokio::time::timeout(Duration::from_secs(3), idle.line()).await;
    if !matches!(notification, Ok(Some(ref line)) if line.starts_with("* BYE ")) {
        violations.push("revoked IMAP IDLE session exposed later mailbox updates");
    }
    drop(idle);

    let (_, password) = app
        .create_app_password(user.id, "Inactive idle session")
        .await
        .unwrap();
    let mut idle = Client::connect(servers.ports[0], &connector).await;
    idle.imap_login(&user.email, &password).await;
    assert!(
        idle.imap("s", "SELECT INBOX")
            .await
            .last()
            .unwrap()
            .starts_with("s OK ")
    );
    idle.idle_start().await;
    app.update_user(
        &fixture.operator().await,
        user.id,
        UserUpdate {
            display_name: "Idle user".into(),
            role: "user".into(),
            active: false,
            quota_bytes: 1000000,
        },
    )
    .await
    .unwrap();
    let notification = tokio::time::timeout(Duration::from_secs(3), idle.line()).await;
    if !matches!(notification, Ok(Some(ref line)) if line.starts_with("* BYE ")) {
        violations.push("inactive account retained its IMAP IDLE session");
    }
    drop(idle);
    servers.close().await;
    app.pool.close().await;
    drop(app);
    fixture.close().await;
    assert!(violations.is_empty(), "{}", violations.join("; "));
}
