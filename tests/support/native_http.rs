//! Actual TLS framing for recovery/session boundary tests. Broader protocol
//! interoperability is independently checked by the Python clients as well.
use base64::{Engine, engine::general_purpose::STANDARD};
use solidmailer::{http::Transport, model::User, net::Wire, tls::TlsManager};
use std::sync::Arc;
use uuid::Uuid;

pub struct Server {
    pub port: u16,
    task: tokio::task::JoinHandle<()>,
}
impl Server {
    pub async fn start(router: axum::Router, tls: Arc<TlsManager>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted=listener.accept()=>{
                        let (stream,peer)=accepted.unwrap();let tls=tls.clone();let router=router.clone();
                        connections.spawn(async move {
                            if let Ok(wire)=Wire::plain(stream,peer).upgrade(tls.server_config(true).await).await {
                                let _=solidmailer::server::serve_http(wire.reader.into_inner(),router,Transport {peer,secure:true,channel_binding:None}).await;
                            }
                        });
                    }
                    _=connections.join_next(),if !connections.is_empty()=>{}
                }
            }
        });
        Self { port, task }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    url: String,
    owner: Uuid,
    authorization: String,
    directory: bool,
    client: Uuid,
}
impl Client {
    pub fn new(port: u16, user: &User, password: &str, endpoint: &str) -> Self {
        Self {
            // Only the disposable fixture's self-signed certificate is bypassed.
            http: reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap(),
            url: format!("https://127.0.0.1:{port}{endpoint}"),
            owner: user.id,
            authorization: format!(
                "Basic {}",
                STANDARD.encode(format!("{}:{password}", user.email))
            ),
            directory: endpoint == "/mapi/nspi/",
            client: Uuid::new_v4(),
        }
    }
    pub async fn request(
        &self,
        kind: &str,
        cookie: Option<&str>,
        body: Vec<u8>,
    ) -> reqwest::Response {
        let mut request = self
            .http
            .post(&self.url)
            .header("content-type", "application/mapi-http")
            .header("authorization", &self.authorization)
            .header("X-RequestType", kind)
            .header("X-RequestId", format!("{}:1", self.client))
            .header("X-ClientInfo", self.client.to_string());
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        request.body(body).send().await.unwrap()
    }
    pub async fn call(&self, kind: &str, cookie: Option<&str>, body: Vec<u8>) -> Reply {
        Reply::read(self.request(kind, cookie, body).await).await
    }
    pub async fn connect(&self) -> Reply {
        if self.directory {
            return self.call("Bind", None, vec![0; 9]).await;
        }
        let dn = format!(
            "/o=solidMailer/ou=Servers/cn=Recipients/cn={}",
            self.owner.simple()
        );
        let mut body = dn.into_bytes();
        body.push(0);
        for value in [0u32, 1252, 1033, 1033, 0] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        self.call("Connect", None, body).await
    }
}
pub struct Reply {
    pub status: u16,
    pub code: Option<u8>,
    headers: axum::http::HeaderMap,
}
impl Reply {
    pub async fn read(response: reqwest::Response) -> Self {
        let status = response.status().as_u16();
        let mut headers = response.headers().clone();
        let bytes = response.bytes().await.unwrap();
        assert!(bytes.len() <= 1024 * 1024);
        if let Some(offset) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            for line in std::str::from_utf8(&bytes[..offset]).unwrap().split("\r\n") {
                if let Some(code) = line.strip_prefix("X-ResponseCode: ") {
                    headers.insert("X-ResponseCode", code.parse().unwrap());
                }
            }
        }
        let code = headers
            .get("X-ResponseCode")
            .and_then(|code| code.to_str().ok())
            .and_then(|code| code.parse().ok());
        Self {
            status,
            code,
            headers,
        }
    }
    pub fn cookie(&self) -> String {
        self.headers["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }
}
