use super::*;

#[derive(Default, Debug)]
pub(crate) struct Policy {
    pub mode: String,
    pub mx: Vec<String>,
    pub lines: Vec<String>,
    max_age: i32,
}
impl Policy {
    pub(crate) fn applies(&self) -> bool {
        matches!(self.mode.as_str(), "testing" | "enforce")
    }
    pub(crate) fn accepts(&self, host: &str) -> bool {
        !self.applies()
            || self.mx.iter().any(|pattern| {
                if let Some(zone) = pattern.strip_prefix("*.") {
                    host.split_once('.')
                        .is_some_and(|(_, d)| d.eq_ignore_ascii_case(zone))
                } else {
                    pattern.eq_ignore_ascii_case(host)
                }
            })
    }
    fn parse(raw: &str) -> Result<Self> {
        let mut p = Self::default();
        let mut version = false;
        let mut age = None;
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let (field, value) = line.split_once(':').context("Invalid STS field")?;
            let value = value.trim();
            match field.trim() {
                "version" => {
                    ensure!(!version && value == "STSv1", "Invalid STS version");
                    version = true;
                }
                "mode" => {
                    ensure!(
                        p.mode.is_empty() && matches!(value, "none" | "testing" | "enforce"),
                        "Invalid STS mode"
                    );
                    p.mode = value.into();
                }
                "max_age" => {
                    ensure!(age.is_none(), "Duplicate STS lifetime");
                    age = Some(value.parse::<i32>()?);
                }
                "mx" => {
                    ensure!(p.mx.len() < 100, "Too many MX patterns");
                    config::domain(value.strip_prefix("*.").unwrap_or(value))?;
                    p.mx.push(value.trim_end_matches('.').to_ascii_lowercase());
                }
                _ => continue,
            }
            p.lines.push(line.trim().to_owned());
        }
        let age = age.context("No STS lifetime")?;
        ensure!(
            version
                && !p.mode.is_empty()
                && (!p.applies() || !p.mx.is_empty())
                && (0..=31557600).contains(&age),
            "Incomplete STS policy"
        );
        p.max_age = age;
        Ok(p)
    }
}
async fn load(domain: &str) -> Result<(String, Policy)> {
    let url = reqwest::Url::parse(&format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"))?;
    let mut res = https(&url).await?.get(url).send().await?;
    ensure!(res.status() == 200, "STS policy unavailable");
    let mut bytes = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        ensure!(bytes.len() + chunk.len() <= 65536, "STS exceeds 64 KiB");
        bytes.extend_from_slice(&chunk);
    }
    let raw = String::from_utf8(bytes)?;
    let policy = Policy::parse(&raw)?;
    Ok((raw, policy))
}
pub(crate) async fn fetch(app: &App, resolver: &TokioResolver, domain: &str) -> Result<Policy> {
    let cached: Option<(String, String)> = sqlx::query_as(
        "SELECT policy_id,policy FROM sts_cache WHERE domain=$1 AND expires_at>now()",
    )
    .bind(domain)
    .fetch_optional(&app.pool)
    .await?;
    let values = dns::lookup(resolver, &format!("_mta-sts.{domain}"), RecordType::TXT)
        .await
        .unwrap_or_default();
    let ids: Vec<_> = values
        .iter()
        .map(|s| dns::txt(s))
        .filter(|s| s.starts_with("v=STSv1;"))
        .filter_map(|s| {
            s.split(';')
                .find_map(|p| p.trim().strip_prefix("id=").map(String::from))
        })
        .filter(|s| !s.is_empty() && s.len() <= 32 && s.bytes().all(|c| c.is_ascii_alphanumeric()))
        .collect();
    if let [id] = ids.as_slice()
        && cached.as_ref().is_none_or(|(old, _)| old != id)
    {
        match load(domain).await {
            Ok((raw, policy)) => {
                sqlx::query("INSERT INTO sts_cache VALUES($1,$2,$3,now()+$4::integer*interval '1 second')
                    ON CONFLICT(domain) DO UPDATE SET policy_id=$2,policy=$3,expires_at=excluded.expires_at")
                    .bind(domain).bind(id).bind(raw).bind(policy.max_age).execute(&app.pool).await?;
                return Ok(policy);
            }
            Err(_) => tracing::warn!("Failed to refresh MTA-STS policy"),
        }
    }
    match cached {
        Some((_, raw)) => Policy::parse(&raw),
        None => Ok(Policy::default()),
    }
}

#[test]
fn sts_host_matching() {
    let p=Policy::parse("version: STSv1\r\nmode: enforce\r\nmx: *.mx.example.test\r\nmx: server.example.test\r\nmax_age: 86400\r\n").unwrap();
    assert!(p.accepts("MAIL.mx.example.test"));
    assert!(p.accepts("server.example.test"));
    assert!(!p.accepts("mx.example.test"));
    assert!(!p.accepts("mail.other.mx.example.test"));
    assert!(!p.accepts("badmx.example.test"));
    assert!(Policy::parse("version: STSv1\nmode: enforce\nmax_age: 50").is_err());
}
