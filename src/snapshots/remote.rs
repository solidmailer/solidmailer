//! S3 path-style requests with SigV4 and bounded multipart transfers.
use super::*;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, Response, Url};
use std::time::Duration;
use tokio::io::AsyncReadExt;

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    #[serde(default, skip_serializing)]
    pub secret: String,
}
impl Storage {
    pub(super) fn validate(&self) -> Result<()> {
        let url = Url::parse(&self.endpoint).map_err(|_| invalid("Invalid S3 endpoint"))?;
        ensure!(
            url.scheme() == "https"
                && url.domain().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/",
            invalid("Use the HTTPS S3 endpoint without a bucket or path")
        );
        let valid = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
                && !s.contains("..")
        };
        ensure!(
            valid(&self.access_key)
                && valid(&self.region)
                && valid(&self.bucket)
                && self.bucket.len() >= 3,
            invalid("Check the access key ID, region and bucket")
        );
        Ok(())
    }
    pub(super) fn id(&self) -> String {
        hex::encode(Sha256::digest(
            format!("{}:{}", self.endpoint, self.bucket).as_bytes(),
        ))
    }
}
fn sign(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC key length");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}
fn encode(v: &str) -> String {
    v.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
struct Object<'a> {
    client: Client,
    url: Url,
    storage: &'a Storage,
}
impl<'a> Object<'a> {
    async fn new(s: &'a Storage, id: Uuid) -> Result<Self> {
        s.validate()?;
        let url = Url::parse(&s.endpoint)?.join(&format!("{}/solidmailer/{id}.smbak", s.bucket))?;
        let client = crate::transport::https(&url).await?;
        Ok(Self {
            client,
            url,
            storage: s,
        })
    }
    fn request(
        &self,
        method: Method,
        query: &str,
        data: Vec<u8>,
        time: DateTime<Utc>,
    ) -> reqwest::RequestBuilder {
        let date = time.format("%Y%m%d").to_string();
        let stamp = time.format("%Y%m%dT%H%M%SZ").to_string();
        let host = self.url.host_str().unwrap();
        let mut url = self.url.clone();
        if !query.is_empty() {
            url.set_query(Some(query));
        }
        let hash = hex::encode(Sha256::digest(&data));
        let headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical = format!(
            "{method}\n{}\n{query}\nhost:{host}\nx-amz-content-sha256:{hash}\nx-amz-date:{stamp}\n\n{headers}\n{hash}",
            url.path()
        );
        let s = self.storage;
        let scope = format!("{date}/{}/s3/aws4_request", s.region);
        let text = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let date_key = sign(format!("AWS4{}", s.secret).as_bytes(), &date);
        let signing = sign(&sign(&sign(&date_key, &s.region), "s3"), "aws4_request");
        let signature = hex::encode(sign(&signing, &text));
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={headers}, Signature={signature}",
            s.access_key
        );
        self.client
            .request(method, url)
            .header("x-amz-date", stamp)
            .header("x-amz-content-sha256", hash)
            .header("authorization", auth)
            .body(data)
            .timeout(Duration::from_secs(3600))
    }
    async fn send(&self, method: Method, query: &str, data: Vec<u8>) -> Result<Response> {
        let r = self.request(method, query, data, Utc::now()).send().await?;
        ensure!(
            r.status().is_success(),
            "Object storage HTTP {}",
            r.status().as_u16()
        );
        Ok(r)
    }
    async fn xml(&self, query: &str, data: Vec<u8>) -> Result<crate::xml::Node> {
        let mut res = self.send(Method::POST, query, data).await?;
        let mut bytes = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= 128 * 1024,
                "S3 response too long"
            );
            bytes.extend_from_slice(&chunk);
        }
        crate::xml::parse(&bytes)
    }
    async fn multipart(
        &self,
        file: &mut tokio::fs::File,
        query: &str,
        hash: &mut Sha256,
        size: u64,
    ) -> Result<()> {
        let mut done = String::from("<CompleteMultipartUpload>");
        let part_size = (8 * 1024 * 1024).max(size.div_ceil(10000));
        ensure!(
            part_size <= 64 * 1024 * 1024,
            "Archive exceeds multipart size limit"
        );
        let mut remaining = size;
        let mut i = 1;
        while remaining > 0 {
            let count = part_size.min(remaining) as usize;
            let mut chunk = vec![0; count];
            file.read_exact(&mut chunk).await?;
            hash.update(&chunk);
            let res = self
                .send(Method::PUT, &format!("partNumber={i}&{query}"), chunk)
                .await?;
            let tag = res
                .headers()
                .get("etag")
                .context("S3 omitted ETag")?
                .to_str()?;
            ensure!(
                tag.len() < 256 && !tag.contains(['<', '>', '&']),
                "Invalid ETag"
            );
            done.push_str(&format!(
                "<Part><PartNumber>{i}</PartNumber><ETag>{tag}</ETag></Part>"
            ));
            remaining -= count as u64;
            i += 1;
        }
        done.push_str("</CompleteMultipartUpload>");
        ensure!(
            self.xml(query, done.into_bytes()).await?.name == "CompleteMultipartUploadResult",
            "Multipart upload failed"
        );
        Ok(())
    }
}
pub(super) async fn upload(s: &Storage, id: Uuid, path: &Path) -> Result<()> {
    let object = Object::new(s, id).await?;
    transfer(&object, path).await
}
async fn transfer(object: &Object<'_>, path: &Path) -> Result<()> {
    let mut file = tokio::fs::File::open(path).await?;
    let size = file.metadata().await?.len();
    let mut hash = Sha256::new();
    if size <= 8 * 1024 * 1024 {
        let mut data = Vec::new();
        file.read_to_end(&mut data).await?;
        hash.update(&data);
        object.send(Method::PUT, "", data).await?;
    } else {
        let root = object.xml("uploads=", vec![]).await?;
        let token = root
            .children()
            .find(|c| c.name == "UploadId")
            .context("S3 upload id missing")?
            .text();
        let query = format!("uploadId={}", encode(&token));
        if let Err(e) = object.multipart(&mut file, &query, &mut hash, size).await {
            let _ = object.send(Method::DELETE, &query, vec![]).await;
            return Err(e);
        }
    }
    let mut response = object.send(Method::GET, "", vec![]).await?;
    let mut check = Sha256::new();
    let mut count = 0;
    while let Some(chunk) = response.chunk().await? {
        count += chunk.len() as u64;
        ensure!(count <= size, "Too much data from S3");
        check.update(chunk);
    }
    ensure!(
        count == size && hash.finalize() == check.finalize(),
        "Remote backup did not verify"
    );
    Ok(())
}
pub(super) async fn remove(s: &Storage, id: Uuid) -> Result<()> {
    Object::new(s, id)
        .await?
        .send(Method::DELETE, "", vec![])
        .await?;
    Ok(())
}
#[test]
fn s3_request_construction() {
    let store = Storage {
        region: "auto".into(),
        bucket: "test-bucket".into(),
        endpoint: "https://objects.example.test".into(),
        access_key: "KEY".into(),
        secret: "token".into(),
    };
    store.validate().unwrap();
    let object = Object {
        client: Client::new(),
        storage: &store,
        url: Url::parse("https://objects.example.test/test-bucket/solidmailer/abc.smbak").unwrap(),
    };
    let req = object
        .request(
            Method::PUT,
            "partNumber=1&uploadId=foo%2Bbar",
            vec![42],
            DateTime::from_timestamp(1734000000, 0).unwrap(),
        )
        .build()
        .unwrap();
    assert_eq!(req.url().query(), Some("partNumber=1&uploadId=foo%2Bbar"));
    assert_eq!(encode("a/b+c="), "a%2Fb%2Bc%3D");
    assert!(
        req.headers()["authorization"].to_str().unwrap().ends_with(
            "Signature=e22d324dc461d8cf84f879cd596c7d299bf375d3b96232c61adf0575c323e982"
        )
    );
}

#[tokio::test]
async fn multipart_round_trip_and_corrupt_readback() {
    use axum::{
        Router,
        body::Bytes,
        extract::State,
        http::{HeaderMap, Uri},
        routing::any,
    };
    type Data = Arc<tokio::sync::Mutex<Vec<u8>>>;
    async fn respond(
        State(state): State<Data>,
        headers: HeaderMap,
        uri: Uri,
        method: Method,
        bytes: Bytes,
    ) -> (HeaderMap, Vec<u8>) {
        assert!(headers.contains_key("x-amz-date"));
        assert_eq!(
            headers["x-amz-content-sha256"],
            hex::encode(Sha256::digest(&bytes))
        );
        let mut out = HeaderMap::new();
        let mut data = state.lock().await;
        let response=match (method.as_str(),uri.query().unwrap_or("")){
        ("POST","uploads=")=>b"<InitiateMultipartUploadResult><UploadId>id/2=</UploadId></InitiateMultipartUploadResult>".to_vec(),
        ("PUT",q) if q.ends_with("&uploadId=id%2F2%3D")=>{
            data.extend_from_slice(&bytes);
            out.insert("etag","\"part\"".parse().unwrap());vec![]
        }
        ("POST","uploadId=id%2F2%3D")=>{
            assert!(String::from_utf8_lossy(&bytes).contains("<PartNumber>2</PartNumber>"));
            b"<CompleteMultipartUploadResult/>".to_vec()
        }
        ("PUT","")=>{*data=bytes.to_vec();data[0]^=1;vec![]}
        ("GET","")=>data.clone(),
        _=>panic!("Unexpected storage request")
     };
        (out, response)
    }
    let data: Data = Arc::default();
    let router = Router::new()
        .route("/backup", any(respond))
        .layer(axum::extract::DefaultBodyLimit::max(9 * 1024 * 1024))
        .with_state(data.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/backup", listener.local_addr().unwrap())).unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let storage = Storage {
        region: "auto".into(),
        bucket: "test-bucket".into(),
        endpoint: "https://objects.example.test".into(),
        access_key: "KEY".into(),
        secret: "token".into(),
    };
    let obj = Object {
        client: Client::builder().no_proxy().build().unwrap(),
        storage: &storage,
        url,
    };
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("archive");
    let len = 8 * 1024 * 1024 + 100;
    fs::write(&file, vec![42u8; len]).unwrap();
    transfer(&obj, &file).await.unwrap();
    assert_eq!(data.lock().await.len(), len);
    fs::write(&file, b"smaller").unwrap();
    assert!(
        transfer(&obj, &file)
            .await
            .unwrap_err()
            .to_string()
            .contains("did not verify")
    );
    task.abort();
}
