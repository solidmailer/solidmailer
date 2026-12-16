//! Same-origin webmail operations over the existing mailbox and DAV stores.
use super::*;
use crate::{
    core::invalid,
    dav::store::{CollectionKind, Conditions},
    filters::Rules,
};
use anyhow::ensure;
use axum::extract::Query;

pub(super) fn routes(max: usize) -> Router<HttpState> {
    Router::new()
        .route("/mail/meetings/{message}/{part}", get(meeting).post(rsvp))
        .route("/mail/availability", get(availability).put(sharing))
        .route("/mail/drafts/{id}", delete(retire))
        .route("/mail/scheduled", get(outbox).post(schedule))
        .route("/mail/scheduled/{id}", delete(cancel))
        .route("/mail/templates", get(templates).post(template))
        .route("/mail/templates/{id}", delete(remove))
        .route("/mail/rules", get(rules).put(save_rules))
        .layer(DefaultBodyLimit::max(300 * 1024))
        .route(
            "/mail/resources",
            get(list)
                .post(folder)
                .delete(trash)
                .put(save)
                .layer(DefaultBodyLimit::max(max)),
        )
        .route("/mail/resource", get(download))
}
async fn outbox(State(s): State<HttpState>, actor: Actor) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.scheduled_emails(&actor.user).await?))
}
async fn schedule(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<crate::jmap::Schedule>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.schedule_email(&actor.user, input).await?))
}
async fn retire(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    s.app.retire_draft(&actor.user, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn cancel(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    s.app.cancel_email(&actor.user, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn rules(State(s): State<HttpState>, actor: Actor) -> Result<Json<Rules>, ApiError> {
    Ok(Json(s.app.personal_rules(&actor.user).await?))
}
async fn save_rules(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Rules>,
) -> Result<StatusCode, ApiError> {
    s.app.set_personal_rules(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn templates(State(s): State<HttpState>, actor: Actor) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(
        sqlx::query_scalar(
            "SELECT to_jsonb(t)-'owner_id' FROM templates t WHERE owner_id=$1 ORDER BY name",
        )
        .bind(actor.user.id)
        .fetch_all(&s.app.pool)
        .await?,
    ))
}
#[derive(Deserialize)]
struct Template {
    name: String,
    subject: String,
    body: String,
    html: String,
}
async fn template(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Template>,
) -> Result<StatusCode, ApiError> {
    save_template(&s.app, &actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn save_template(app: &App, user: &User, t: Template) -> anyhow::Result<()> {
    let name = t.name.trim();
    ensure!(
        (1..=100).contains(&name.len())
            && t.subject.len() <= 1024
            && t.body.len() + t.html.len() <= 128 * 1024
            && !t.subject.chars().any(char::is_control)
            && !name.chars().any(char::is_control)
            && !t.body.contains('\0')
            && !t.html.contains('\0'),
        invalid("Check template name and size")
    );
    let mut tx = app.pool.begin().await?;
    crate::core::lock_owner(&mut tx, user.id).await?;
    ensure!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM templates WHERE owner_id=$1 AND name<>$2"
        )
        .bind(user.id)
        .bind(name)
        .fetch_one(&mut *tx)
        .await?
            < 50,
        CoreError::Quota
    );
    sqlx::query(
        "INSERT INTO templates(id,owner_id,name,subject,body,html) VALUES($1,$2,$3,$4,$5,$6)
        ON CONFLICT(owner_id,name) DO UPDATE SET subject=$4,body=$5,html=$6",
    )
    .bind(Uuid::new_v4())
    .bind(user.id)
    .bind(name)
    .bind(t.subject)
    .bind(t.body)
    .bind(t.html)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
async fn remove(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    sqlx::query("DELETE FROM templates WHERE owner_id=$1 AND id=$2")
        .bind(actor.user.id)
        .bind(id)
        .execute(&s.app.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
struct Resource {
    path: String,
    etag: Option<String>,
    before: Option<String>,
}
impl Resource {
    fn path(&self) -> anyhow::Result<String> {
        let path = crate::config::dav_path(&self.path).map_err(invalid)?;
        ensure!(
            matches!(
                path.split('/').next(),
                Some("files" | "addressbooks" | "calendars")
            ),
            CoreError::Forbidden
        );
        Ok(path)
    }
    fn conditions(&self) -> Conditions {
        Conditions {
            if_match: self.etag.as_ref().map(|s| format!("\"{s}\"")),
            if_none_match: self.etag.is_none().then(|| "*".to_string()),
            ..Default::default()
        }
    }
}
async fn list(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Resource>,
) -> Result<Json<Value>, ApiError> {
    let path = input.path()?;
    let owner = actor.user.id;
    let mut items:Vec<Value>=sqlx::query_scalar("WITH page AS MATERIALIZED (SELECT path,collection,content_type,etag,
        octet_length(content)::bigint AS bytes,modified_at,resource_uid,start_at,end_at,content
        FROM dav_nodes WHERE owner_id=$1 AND parent_path=$2 AND path>$3 ORDER BY path LIMIT 201)
        SELECT jsonb_build_object('path',path,'collection',collection,'type',content_type,'etag',etag,'size',bytes,
        'modified',modified_at,'uid',resource_uid,'start',start_at,'end',end_at,'content',
        CASE WHEN NOT $4 AND NOT collection AND sum(bytes) OVER (ORDER BY path)<=4194304 THEN convert_from(content,'UTF8') END)
        FROM page ORDER BY path").bind(owner).bind(&path).bind(input.before.unwrap_or_default()).bind(path.starts_with("files")).fetch_all(&s.app.pool).await?;
    let more = items.len() > 200;
    items.truncate(200);
    Ok(Json(json!({"items":items,"more":more})))
}
async fn save(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Resource>,
    headers: HeaderMap,
    data: Bytes,
) -> Result<Json<Value>, ApiError> {
    let path = input.path()?;
    let mime = if path.starts_with("calendars/") {
        "text/calendar"
    } else if path.starts_with("addressbooks/") {
        "text/vcard"
    } else {
        headers
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
    };
    let result = s
        .app
        .dav_put(
            actor.user.id,
            &path,
            data.to_vec(),
            mime,
            &input.conditions(),
        )
        .await
        .map_err(dav_error)?;
    Ok(Json(json!({"etag":result.etag})))
}
fn dav_error(e: anyhow::Error) -> ApiError {
    if e.is::<crate::dav::store::DavError>() {
        CoreError::Conflict.into()
    } else {
        e.into()
    }
}
async fn folder(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Resource>,
) -> Result<StatusCode, ApiError> {
    let path = input.path()?;
    if !path.starts_with("files/") {
        return Err(CoreError::Forbidden.into());
    }
    s.app
        .dav_create_collection(actor.user.id, &path, CollectionKind::Directory, json!({}))
        .await?;
    Ok(StatusCode::CREATED)
}
async fn trash(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Resource>,
) -> Result<StatusCode, ApiError> {
    if input.etag.is_none() {
        return Err(CoreError::Conflict.into());
    }
    s.app
        .dav_delete(actor.user.id, &input.path()?, &input.conditions())
        .await
        .map_err(dav_error)?;
    Ok(StatusCode::NO_CONTENT)
}
async fn download(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Resource>,
) -> Result<Response, ApiError> {
    let data: Vec<u8> = sqlx::query_scalar(
        "SELECT content FROM dav_nodes WHERE owner_id=$1 AND path=$2 AND NOT collection",
    )
    .bind(actor.user.id)
    .bind(input.path()?)
    .fetch_optional(&s.app.pool)
    .await?
    .ok_or(CoreError::NotFound)?;
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
            (axum::http::header::CONTENT_DISPOSITION, "attachment"),
        ],
        data,
    )
        .into_response())
}

#[derive(Deserialize)]
struct Availability {
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
    email: Option<String>,
}
async fn availability(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Availability>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        s.app
            .availability(
                actor.user.id,
                input.email.as_deref(),
                input.start,
                input.end,
            )
            .await?,
    ))
}
#[derive(Deserialize)]
struct Sharing {
    shared: bool,
}
async fn sharing(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Sharing>,
) -> Result<StatusCode, ApiError> {
    sqlx::query("UPDATE users SET share_busy=$2 WHERE id=$1 AND active")
        .bind(actor.user.id)
        .bind(input.shared)
        .execute(&s.app.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn meeting(
    State(s): State<HttpState>,
    actor: Actor,
    Path((message, part)): Path<(Uuid, String)>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        s.app.meeting(&actor.user, message, &part, None).await?,
    ))
}
#[derive(Deserialize)]
struct ResponseStatus {
    status: String,
}
async fn rsvp(
    State(s): State<HttpState>,
    actor: Actor,
    Path((message, part)): Path<(Uuid, String)>,
    Json(input): Json<ResponseStatus>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        s.app
            .meeting(&actor.user, message, &part, Some(&input.status))
            .await?,
    ))
}
