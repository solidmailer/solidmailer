use super::auth::Actor;
use crate::{
    config,
    core::CoreError,
    http::{ApiError, HttpState},
    xml,
};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
const OUTLOOK: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006";
const MOBILE: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/requestschema/2006";
const RESULT: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";
pub(super) fn legacy_dn(id: uuid::Uuid) -> String {
    format!("/o=solidMailer/ou=Servers/cn=Recipients/cn={}", id.simple())
}
pub(super) async fn discover(
    State(state): State<HttpState>,
    actor: Actor,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let node =
        xml::parse(&body).map_err(|_| CoreError::Invalid("invalid Autodiscover XML".into()))?;
    if node.name != "Autodiscover" || !matches!(node.namespace.as_str(), OUTLOOK | MOBILE) {
        return Err(CoreError::Invalid("unsupported Autodiscover schema".into()).into());
    }
    let request = node
        .child(&node.namespace, "Request")
        .ok_or_else(|| CoreError::Invalid("Autodiscover Request is missing".into()))?;
    if let Some(email) = request.child(&node.namespace, "EMailAddress") {
        let email = config::email(&email.text()).map_err(crate::core::invalid)?;
        if !state.app.can_send_as(&actor.user, &email).await? {
            return Err(CoreError::Forbidden.into());
        }
    } else {
        let dn = request
            .child(&node.namespace, "LegacyDN")
            .ok_or_else(|| CoreError::Invalid("Autodiscover email is missing".into()))?
            .text();
        if !dn.eq_ignore_ascii_case(&legacy_dn(actor.user.id)) {
            return Err(CoreError::Forbidden.into());
        }
    }
    let settings = state.app.settings().await?;
    let base = format!(
        "https://{}{}",
        settings.hostname,
        state
            .app
            .config
            .https_bind
            .filter(|address| address.port() != 443)
            .map(|address| format!(":{}", address.port()))
            .unwrap_or_default()
    );
    let base = xml::escape(&base);
    let name = xml::escape(&actor.user.display_name);
    let email = xml::escape(&actor.user.email);
    let output = if node.namespace == MOBILE {
        format!(
            "<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\"><Response xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006\"><Culture>en:us</Culture><User><DisplayName>{name}</DisplayName><EMailAddress>{email}</EMailAddress></User><Action><Settings><Server><Type>MobileSync</Type><Url>{base}/Microsoft-Server-ActiveSync</Url><Name>{}</Name></Server></Settings></Action></Response></Autodiscover>",
            xml::escape(&settings.hostname)
        )
    } else {
        if request
            .child(OUTLOOK, "AcceptableResponseSchema")
            .is_some_and(|schema| schema.text() != RESULT)
        {
            return Err(
                CoreError::Invalid("unsupported Autodiscover response schema".into()).into(),
            );
        }
        let mailbox = format!(
            "{}@{}",
            actor.user.id,
            actor
                .user
                .email
                .rsplit_once('@')
                .ok_or(CoreError::Unauthorized)?
                .1
        );
        let mapi = if headers
            .get("X-MapiHttpCapability")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u32>().ok())
            .is_some_and(|version| version >= 1)
        {
            format!(
                "<Protocol Type=\"mapiHttp\" Version=\"1\"><MailStore><InternalUrl>{base}/mapi/emsmdb/?MailboxId={mailbox}</InternalUrl><ExternalUrl>{base}/mapi/emsmdb/?MailboxId={mailbox}</ExternalUrl></MailStore><AddressBook><InternalUrl>{base}/mapi/nspi/?MailboxId={mailbox}</InternalUrl><ExternalUrl>{base}/mapi/nspi/?MailboxId={mailbox}</ExternalUrl></AddressBook></Protocol>"
            )
        } else {
            String::new()
        };
        let ews = format!(
            "<Protocol><Type>EXCH</Type><Server>{}</Server><ASUrl>{base}/EWS/Exchange.asmx</ASUrl><EwsUrl>{base}/EWS/Exchange.asmx</EwsUrl><OOFUrl>{base}/EWS/Exchange.asmx</OOFUrl><OABUrl>{base}/OAB/</OABUrl><AuthPackage>NTLM</AuthPackage></Protocol>",
            xml::escape(&settings.hostname)
        );
        format!(
            "<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\"><Response xmlns=\"{RESULT}\"><User><DisplayName>{name}</DisplayName><LegacyDN>{}</LegacyDN><AutoDiscoverSMTPAddress>{email}</AutoDiscoverSMTPAddress></User><Account><AccountType>email</AccountType><Action>settings</Action>{mapi}{ews}</Account></Response></Autodiscover>",
            xml::escape(&legacy_dn(actor.user.id))
        )
    };
    Ok((
        [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>{output}"),
    )
        .into_response())
}
