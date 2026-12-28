//! Resolve policy after address expansion. SMTP has one final DATA reply.
//! Keep mandatory server checks independent of a recipient's custom scores.
use super::*;
use crate::{antivirus, mail};
use std::collections::BTreeMap;

#[derive(Default, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Rule {
    pub scores: Option<[f32; 3]>,
    pub lock: bool,
    pub max_mib: Option<i32>,
    pub encrypted: bool,
    pub macros: bool,
    pub active_pdf: bool,
    pub extensions: Vec<String>,
    pub mime_types: Vec<String>,
    pub no_ai: bool,
    pub block_list: Vec<String>,
    pub allow_list: Vec<String>,
    pub reject_files: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Target {
    pub domain: String,
    pub owner: Option<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    pub target: Target,
    pub rule: Option<Rule>,
}
#[derive(Clone, Serialize)]
pub(crate) struct Effective {
    pub scores: [f32; 3],
    pub source: &'static str,
    pub lock: bool,
    pub no_ai: bool,
    pub reject_files: bool,
    pub av: antivirus::Policy,
    pub block_list: Vec<String>,
    pub allow_list: Vec<String>,
}
impl Effective {
    fn new(s: &Settings, av: antivirus::Policy) -> Self {
        Self {
            scores: [s.junk_score, s.hold_score, s.reject_score],
            source: "Server",
            lock: s.lock_scores,
            no_ai: false,
            reject_files: false,
            av,
            block_list: vec![],
            allow_list: vec![],
        }
    }
    fn apply(&mut self, rule: &Rule, source: &'static str) {
        if let Some(scores) = rule.scores
            && !self.lock
        {
            self.scores = scores;
            self.source = source;
        }
        if !self.lock {
            self.allow_list.extend(rule.allow_list.clone())
        }
        self.lock |= rule.lock;
        self.block_list.extend(rule.block_list.clone());
        self.no_ai |= rule.no_ai;
        self.reject_files |= rule.reject_files;
        rule.extend_av(&mut self.av);
    }
}
impl Rule {
    pub(crate) fn extend_av(&self, av: &mut antivirus::Policy) {
        if let Some(n) = self.max_mib {
            av.max_mib = av.max_mib.min(n)
        }
        av.extensions.extend(self.extensions.clone());
        av.mime_types.extend(self.mime_types.clone());
        av.encrypted |= self.encrypted;
        av.macros |= self.macros;
        av.active_pdf |= self.active_pdf;
    }
}
async fn load(
    tx: &mut Tx<'_>,
    domain: &str,
    owner: Option<Uuid>,
) -> Result<(Option<Rule>, Option<Rule>)> {
    let rows: Vec<(bool, sqlx::types::Json<Rule>)> = sqlx::query_as(
        "SELECT owner_id IS NOT NULL,rules FROM protection_rules WHERE domain=$1 OR owner_id=$2",
    )
    .bind(domain)
    .bind(owner)
    .fetch_all(&mut **tx)
    .await?;
    let (mut d, mut u) = (None, None);
    for (account, r) in rows {
        if account {
            u = Some(r.0)
        } else {
            d = Some(r.0)
        }
    }
    Ok((d, u))
}
async fn scoped(
    tx: &mut Tx<'_>,
    actor: &User,
    target: &Target,
    write: bool,
) -> Result<(String, bool)> {
    let scope = directory::Scope::load(tx, actor, write).await?;
    let domain = if let Some(owner) = target.owner {
        let email = scope.account(tx, owner).await?;
        let d = directory::host(&email);
        ensure!(
            target.domain.is_empty() || d == target.domain,
            CoreError::Forbidden
        );
        d.to_owned()
    } else if target.domain.is_empty() && !write {
        String::new()
    } else {
        config::domain(&target.domain).map_err(invalid)?
    };
    scope.domain(&domain)?;
    if !domain.is_empty() {
        ensure!(
            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM domains WHERE name=$1)")
                .bind(&domain)
                .fetch_one(&mut **tx)
                .await?,
            CoreError::NotFound
        );
    }
    Ok((domain, scope.global))
}
impl App {
    pub(crate) async fn protection_rule(&self, actor: &User, t: Target) -> Result<Value> {
        let mut tx = self.pool.begin().await?;
        let (domain, global) = scoped(&mut tx, actor, &t, false).await?;
        let (d, u) = load(&mut tx, &domain, t.owner).await?;
        let s: Settings = sqlx::query_as("SELECT * FROM screening")
            .fetch_one(&mut *tx)
            .await?;
        let mut effective = Effective::new(&s, antivirus::policy(&mut *tx).await?);
        let mut inherited = effective.clone();
        if let Some(r) = &d {
            effective.apply(r, "Domain")
        }
        if t.owner.is_some() {
            inherited = effective.clone()
        }
        if let Some(r) = &u {
            effective.apply(r, "Mailbox")
        }
        let ai:bool=sqlx::query_scalar("SELECT settings @> '{\"enabled\":true,\"automatic\":true}' AND NOT EXISTS(SELECT FROM ai_opt_out WHERE owner_id=$1) AND NOT EXISTS(SELECT FROM teams WHERE owner_id=$1) FROM ai_policy").bind(t.owner).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(
            json!({"domain":domain,"rule":if t.owner.is_some(){u}else{d},"effective":effective,"inherited":inherited,"global":global,"automatic":global&&ai&&!effective.no_ai}),
        )
    }
    pub(crate) async fn set_protection_rule(&self, actor: &User, mut input: Change) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let t = &input.target;
        let (domain, global) = scoped(&mut tx, actor, t, true).await?;
        if !global {
            // A delegated administrator may not clear a server-defined lock, an
            // explicit privacy restriction or a trusted sender exception.
            let (d, u) = load(&mut tx, &domain, t.owner).await?;
            if let Some(existing) = if t.owner.is_some() { u } else { d } {
                ensure!(
                    !existing.lock && !existing.no_ai && existing.allow_list.is_empty(),
                    CoreError::Forbidden
                );
            }
        }
        if let Some(r) = &mut input.rule {
            if let Some([a, b, c]) = r.scores {
                ensure!(
                    a > 0. && a <= b && b <= c && c <= 1000.,
                    invalid("Check the order of the spam thresholds")
                );
            }
            ensure!(
                r.max_mib.is_none_or(|n| (1..=100).contains(&n)),
                invalid("Use a limit from 1 to 100 MiB")
            );
            antivirus::validate_types(&r.extensions, &r.mime_types)?;
            normalize(&mut r.allow_list, &mut r.block_list)?;
            let s: Settings = sqlx::query_as("SELECT * FROM screening")
                .fetch_one(&mut *tx)
                .await?;
            let (parent, _) = load(&mut tx, &domain, t.owner).await?;
            ensure!(
                !(s.lock_scores || (t.owner.is_some() && parent.as_ref().is_some_and(|p| p.lock)))
                    || (r.scores.is_none() && r.allow_list.is_empty()),
                invalid("Spam thresholds are locked by the parent policy")
            );
            ensure!(
                global || (r.allow_list.is_empty() && !r.lock && !r.no_ai),
                CoreError::Forbidden
            );
        }
        let d = t.owner.is_none().then_some(domain.as_str());
        sqlx::query("DELETE FROM protection_rules WHERE domain=$1 OR owner_id=$2")
            .bind(d)
            .bind(t.owner)
            .execute(&mut *tx)
            .await?;
        if let Some(rule) = input.rule {
            sqlx::query("INSERT INTO protection_rules(domain,owner_id,rules) VALUES($1,$2,$3)")
                .bind(d)
                .bind(t.owner)
                .bind(json!(rule))
                .execute(&mut *tx)
                .await?;
        }
        directory::audit(
            &mut tx,
            actor,
            "protection.rules",
            &t.owner.map(|id| id.to_string()).unwrap_or(domain),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
pub(crate) struct Policies {
    server: Effective,
    domains: BTreeMap<String, Rule>,
    owners: BTreeMap<Uuid, (String, Option<Rule>)>,
    evidence: antivirus::attachments::Evidence,
}
impl Policies {
    pub async fn read(
        tx: &mut Tx<'_>,
        owners: &[Uuid],
        addresses: &[String],
        s: &Settings,
        raw: &[u8],
    ) -> Result<Self> {
        let mut av = antivirus::policy(&mut **tx).await?;
        av.inbound = s.antivirus;
        let mut domains = BTreeMap::new();
        let mut users = BTreeMap::new();
        let mut names: Vec<_> = addresses
            .iter()
            .map(|a| directory::host(a).to_lowercase())
            .collect();
        let rows:Vec<(Uuid,String,Option<sqlx::types::Json<Rule>>)>=sqlx::query_as("SELECT id,u.domain,r.rules FROM users u LEFT JOIN protection_rules r ON r.owner_id=u.id WHERE id=ANY($1)").bind(owners).fetch_all(&mut **tx).await?;
        for (id, d, r) in rows {
            names.push(d.clone());
            users.insert(id, (d, r.map(|r| r.0)));
        }
        let rows: Vec<(String, sqlx::types::Json<Rule>)> =
            sqlx::query_as("SELECT domain,rules FROM protection_rules WHERE domain=ANY($1)")
                .bind(names)
                .fetch_all(&mut **tx)
                .await?;
        for (d, r) in rows {
            domains.insert(d, r.0);
        }
        let mut evidence = antivirus::attachments::Evidence::default();
        if s.antivirus && (!domains.is_empty() || users.values().any(|(_, r)| r.is_some())) {
            evidence.collect(raw, &av)?;
        }
        Ok(Self {
            server: Effective::new(s, av),
            domains,
            owners: users,
            evidence,
        })
    }
    pub fn effective(&self, id: Uuid, addresses: &[String]) -> Result<Effective> {
        let (domain, owner) = self.owners.get(&id).ok_or(CoreError::NotFound)?;
        let mut p = self.server.clone();
        if let Some(r) = self.domains.get(domain) {
            p.apply(r, "Domain")
        }
        if let Some(r) = owner {
            p.apply(r, "Mailbox")
        }
        // An alias in another domain may tighten checks but cannot relax the
        // destination's policy or confer a sender exception.
        for name in addresses
            .iter()
            .map(|a| directory::host(a).to_lowercase())
            .collect::<std::collections::BTreeSet<_>>()
        {
            if &name != domain
                && let Some(r) = self.domains.get(&name)
            {
                let mut constraint = r.clone();
                constraint.allow_list.clear();
                constraint.scores = constraint
                    .scores
                    .map(|scores| std::array::from_fn(|i| scores[i].min(p.scores[i])));
                p.apply(&constraint, "Alias domain")
            }
        }
        Ok(p)
    }
    pub fn file_reason(&self, p: &Effective, raw: &[u8]) -> Option<&'static str> {
        if !self.server.av.inbound {
            return None;
        }
        if raw.len() > p.av.max_mib as usize * 1024 * 1024 && p.av.max_mib < self.server.av.max_mib
        {
            return Some("Recipient scan size limit");
        }
        self.evidence.blocked(&p.av)
    }
    pub fn classify(
        &self,
        id: Uuid,
        addresses: &[String],
        msg: &mail::Metadata,
        from: &str,
        v: &Decision,
        raw: &[u8],
    ) -> Result<(Decision, bool, bool)> {
        let p = self.effective(id, addresses)?;
        let mut x = Decision {
            threshold: p.scores[0],
            locked: p.lock,
            allowed: v.allowed || (v.aligned && listed(&p.allow_list, &msg.from)),
            score: v.score,
            junk: v.junk,
            aligned: v.aligned,
            ..Default::default()
        };
        let mut reject = false;
        if let Some(reason) = self
            .file_reason(&p, raw)
            .or_else(|| v.heuristic.filter(|r| antivirus::applies(&p.av, r)))
        {
            reject = p.reject_files;
            x.antivirus_hold = true;
            x.hold = Some(reason);
        } else if !v.internal && (listed(&p.block_list, &msg.from) || listed(&p.block_list, from)) {
            reject = true;
            x.hold = Some("Recipient block list")
        } else if v.scanned && !x.allowed {
            reject = x.score >= p.scores[2];
            if reject || x.score >= p.scores[1] {
                x.hold = Some(if reject {
                    "Recipient rejection in mixed delivery"
                } else {
                    "High spam score"
                })
            }
        }
        Ok((x, reject, p.no_ai))
    }
}

fn processes() -> Value {
    let mut data = BTreeMap::<String, (u64, u64, u64)>::new();
    let Ok(dirs) = std::fs::read_dir("/proc") else {
        return json!({});
    };
    let now = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|v| v.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or_default() as u64;
    let hz = rustix::param::clock_ticks_per_second();
    for dir in dirs.flatten().take(8192) {
        if !dir
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|b| b.is_ascii_digit())
        {
            continue;
        }
        let Ok(cmd) = std::fs::read_to_string(dir.path().join("comm")) else {
            continue;
        };
        let Some(key) = ["rspamd", "freshclam", "clamd"]
            .into_iter()
            .find(|k| cmd.trim() == *k || cmd.starts_with(&format!("{k}:")))
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(dir.path().join("stat")) else {
            continue;
        };
        let Some((_, tail)) = stat.rsplit_once(") ") else {
            continue;
        };
        let fields = tail.split_whitespace().collect::<Vec<_>>();
        let field = |n: usize| {
            fields
                .get(n)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or_default()
        };
        let entry = data.entry(key.into()).or_default();
        entry.0 += field(21) * rustix::param::page_size() as u64;
        entry.1 += field(11) + field(12);
        entry.2 = entry.2.max(now.saturating_sub(field(19) / hz));
    }
    json!(
        data.into_iter()
            .map(|(k, (rss, cpu, seconds))| (
                k,
                json!({"rss":rss,"cpu_seconds":cpu/hz,"uptime":seconds})
            ))
            .collect::<BTreeMap<_, _>>()
    )
}
impl App {
    pub(crate) async fn protection_summary(&self, actor: &User, domain: &str) -> Result<Value> {
        self.require_admin(actor).await?;
        let s = self.screening_policy().await?;
        let av = antivirus::policy(&self.pool).await?;
        let days:Vec<Value>=sqlx::query_scalar("WITH daily AS (SELECT (happened_at AT TIME ZONE 'UTC')::date AS day,
        count(*) FILTER(WHERE status IN ('accepted','junk','quarantined','rejected')) AS screened,
        count(*) FILTER(WHERE status='junk' OR (status IN ('quarantined','rejected') AND detail !~* 'antivirus|attachment|macro|pdf|malware|scan size|file type|extension|mime')) AS spam,
        count(*) FILTER(WHERE status IN ('quarantined','rejected') AND detail ~* 'antivirus|attachment|macro|pdf|malware|scan size|file type|extension|mime') AS threats,
        count(*) FILTER(WHERE status='released' AND detail='Marked as legitimate') AS corrected,
        count(*) FILTER(WHERE status='quarantined') AS held
        FROM mail_events WHERE direction='incoming' AND (status<>'rejected' OR detail LIKE '550 5.7.%') AND happened_at>=((now() AT TIME ZONE 'UTC')::date-29) AT TIME ZONE 'UTC'
        AND ($1='' OR lower(split_part(recipient,'@',2))=$1) GROUP BY 1)
        SELECT to_jsonb(daily) FROM daily ORDER BY day").bind(domain).fetch_all(&self.pool).await?;
        let top:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(r) FROM (SELECT coalesce(recipient,split_part(recipient,'@',2)) AS target, count(*) AS hits FROM mail_events
        WHERE direction='incoming' AND status IN ('junk','quarantined','rejected') AND (status<>'rejected' OR detail LIKE '550 5.7.%') AND happened_at>now()-interval '30 days'
        AND ($1='' OR lower(split_part(recipient,'@',2))=$1)
        GROUP BY GROUPING SETS ((recipient),(split_part(recipient,'@',2))) ORDER BY hits DESC LIMIT 12) r").bind(domain).fetch_all(&self.pool).await?;
        let ai:Value=sqlx::query_scalar("SELECT jsonb_build_object('enabled',settings @> '{\"enabled\":true}', 'automatic',settings @> '{\"automatic\":true}') FROM ai_policy").fetch_one(&self.pool).await?;
        let held:i64=sqlx::query_scalar("SELECT count(*) FROM quarantine WHERE $1='' OR EXISTS(SELECT FROM unnest(recipients) r WHERE lower(split_part(r,'@',2))=$1)").bind(domain).fetch_one(&self.pool).await?;
        let components = self.components(actor).await?;
        let resources = tokio::task::spawn_blocking(processes).await?;
        Ok(
            json!({"rspamd_counts":self.screening.counters(),"days":days,"top":top,"held":held,"ai":ai,"components":components,"processes":resources,"rspamd":s.rspamd,"clamav":av.inbound||av.internal||av.webdav||av.outbound,"warn_hours":av.warn_hours}),
        )
    }
}
