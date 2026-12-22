use super::*;
use crate::ai::{Action, Task, Update};

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/admin/integrations/ai", get(status).put(save))
        .route("/admin/integrations/ai/test", post(test))
        .route("/mail/ai", get(options).put(privacy))
        .route("/mail/ai/{id}", get(message).post(run))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

type Output = Result<Json<Value>, ApiError>;
async fn status(State(s): State<HttpState>, actor: Actor) -> Output {
    Ok(Json(s.app.ai_admin(&actor.user).await?))
}
async fn save(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Update>,
) -> Result<StatusCode, ApiError> {
    s.app.ai_update(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Test {
    task: Task,
    revision: Uuid,
}
async fn test(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Test>,
) -> Result<StatusCode, ApiError> {
    s.app
        .ai_test(&actor.user, input.task, input.revision)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn options(State(s): State<HttpState>, actor: Actor) -> Output {
    Ok(Json(s.app.ai_options(&actor.user, None).await?))
}
async fn message(State(s): State<HttpState>, actor: Actor, Path(id): Path<Uuid>) -> Output {
    Ok(Json(s.app.ai_options(&actor.user, Some(id)).await?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Privacy {
    opted_out: bool,
}
async fn privacy(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Privacy>,
) -> Result<StatusCode, ApiError> {
    s.app.ai_privacy(&actor.user, input.opted_out).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn run(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(input): Json<Action>,
) -> Output {
    Ok(Json(s.app.ai_run(actor.user.id, id, input).await?))
}
