use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};

pub trait Connection: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Connection for T {}
pub type BoxConnection = Box<dyn Connection>;

pub struct Wire {
    pub reader: BufReader<BoxConnection>,
    pub peer: SocketAddr,
    pub secure: bool,
}

impl Wire {
    pub fn plain(stream: TcpStream, peer: SocketAddr) -> Self {
        Self {
            reader: BufReader::new(Box::new(stream)),
            peer,
            secure: false,
        }
    }

    pub async fn upgrade(self, config: Arc<rustls::ServerConfig>) -> Result<Self> {
        ensure!(
            self.reader.buffer().is_empty(),
            "plaintext pipelined across a TLS upgrade"
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let stream = tokio::time::timeout(
            Duration::from_secs(15),
            acceptor.accept(self.reader.into_inner()),
        )
        .await
        .context("TLS handshake timed out")??;
        Ok(Self {
            reader: BufReader::new(Box::new(stream)),
            peer: self.peer,
            secure: true,
        })
    }

    pub async fn line(&mut self, limit: usize) -> Result<Vec<u8>> {
        let mut line = Vec::with_capacity(limit.min(4096));
        let count = tokio::time::timeout(
            Duration::from_secs(300),
            (&mut self.reader)
                .take(limit as u64 + 1)
                .read_until(b'\n', &mut line),
        )
        .await
        .context("client timed out")??;
        ensure!(count > 0, "client disconnected");
        ensure!(
            line.len() <= limit && line.ends_with(b"\n"),
            "protocol line limit exceeded"
        );
        Ok(line)
    }

    pub async fn text_line(&mut self, limit: usize) -> Result<String> {
        Ok(String::from_utf8(self.line(limit).await?)
            .context("protocol command is not UTF-8")?
            .trim_end_matches(['\r', '\n'])
            .to_string())
    }

    pub async fn exact(&mut self, size: usize) -> Result<Vec<u8>> {
        let mut bytes = vec![0; size];
        tokio::time::timeout(Duration::from_secs(300), self.reader.read_exact(&mut bytes))
            .await
            .context("client transfer timed out")??;
        Ok(bytes)
    }

    pub async fn write(&mut self, bytes: impl AsRef<[u8]>) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(60), async {
            self.reader.get_mut().write_all(bytes.as_ref()).await?;
            self.reader.get_mut().flush().await
        })
        .await
        .context("client is not reading responses")??;
        Ok(())
    }

    pub async fn dot_message(&mut self, raw: &[u8]) -> Result<()> {
        let mut start = 0;
        while start < raw.len() {
            let end = raw[start..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|n| start + n + 1)
                .unwrap_or(raw.len());
            if raw[start] == b'.' {
                self.write(b".").await?;
            }
            self.write(&raw[start..end]).await?;
            if end == raw.len() && !raw.ends_with(b"\n") {
                self.write(b"\r\n").await?;
            }
            start = end;
        }
        self.write(b".\r\n").await
    }

    pub fn auth_allowed(&self, development_loopback: bool) -> bool {
        self.secure || (development_loopback && self.peer.ip().is_loopback())
    }
}

pub fn sasl_plain(encoded: &str) -> Result<(String, String)> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    ensure!(
        encoded.len() <= 4096,
        "authentication response is too large"
    );
    let decoded = STANDARD
        .decode(encoded)
        .context("invalid authentication encoding")?;
    let fields: Vec<_> = decoded.split(|&b| b == 0).collect();
    ensure!(
        fields.len() == 3 && fields[1].len() <= 254 && fields[2].len() <= 1024,
        "invalid PLAIN authentication response"
    );
    let authorization = std::str::from_utf8(fields[0])?;
    let username = std::str::from_utf8(fields[1])?.to_string();
    ensure!(
        authorization.is_empty() || authorization.eq_ignore_ascii_case(&username),
        "delegated SASL authorization is not permitted"
    );
    Ok((username, String::from_utf8(fields[2].to_vec())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    #[test]
    fn sasl_does_not_authorize_another_identity() {
        assert!(
            sasl_plain(&STANDARD.encode(b"victim@example.com\0user@example.com\0password"))
                .is_err()
        );
        let pair = sasl_plain(&STANDARD.encode(b"\0user@example.com\0password")).unwrap();
        assert_eq!(pair, ("user@example.com".into(), "password".into()));
        assert!(sasl_plain("!!").is_err());
    }
}
