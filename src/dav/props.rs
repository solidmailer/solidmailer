use super::store::Resource;
use crate::{
    model::User,
    xml::{self, Node},
};
use anyhow::{Result, ensure};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use uuid::Uuid;

pub const DAV: &str = "DAV:";
pub const CAL: &str = "urn:ietf:params:xml:ns:caldav";
pub const CARD: &str = "urn:ietf:params:xml:ns:carddav";
pub const CS: &str = "http://calendarserver.org/ns/";
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'`')
    .add(b'{')
    .add(b'}');

pub fn href(user: &User, path: &str, collection: bool) -> String {
    let segments = path
        .split('/')
        .filter(|part| !part.is_empty())
        .map(|part| utf8_percent_encode(part, SEGMENT).to_string())
        .collect::<Vec<_>>()
        .join("/");
    format!(
        "/dav/{}/{}{}",
        user.id,
        segments,
        if collection && !segments.is_empty() {
            "/"
        } else {
            ""
        }
    )
}
pub fn principal(user: &User) -> String {
    format!("/dav/principals/{}/", user.id)
}
pub fn token(user: &User, collection: Uuid, state: i64) -> String {
    format!("urn:solidmailer:sync:{}:{collection}:{state}", user.sync_id)
}

pub struct Requested {
    pub properties: Vec<(String, String)>,
    pub names_only: bool,
    pub all_properties: bool,
}
impl Requested {
    pub fn all() -> Self {
        Self {
            properties: vec![
                (DAV, "displayname"),
                (DAV, "resourcetype"),
                (DAV, "getetag"),
                (DAV, "getlastmodified"),
                (DAV, "creationdate"),
                (DAV, "getcontentlength"),
                (DAV, "getcontenttype"),
                (DAV, "current-user-principal"),
                (DAV, "current-user-privilege-set"),
                (DAV, "supported-report-set"),
                (DAV, "sync-token"),
                (DAV, "supportedlock"),
                (DAV, "lockdiscovery"),
                (CS, "getctag"),
            ]
            .into_iter()
            .map(|(ns, name)| (ns.to_string(), name.to_string()))
            .collect(),
            names_only: false,
            all_properties: true,
        }
    }
    pub fn parse(body: &[u8]) -> Result<Self> {
        if body.is_empty() {
            return Ok(Self::all());
        }
        let root = xml::parse(body)?;
        ensure!(root.is(DAV, "propfind"), "expected DAV propfind");
        let modes = root
            .children()
            .filter(|node| {
                node.namespace == DAV
                    && matches!(node.name.as_str(), "prop" | "allprop" | "propname")
            })
            .count();
        ensure!(modes == 1, "exactly one PROPFIND selection is required");
        if let Some(prop) = root.child(DAV, "prop") {
            let requested = Self::from_prop(prop);
            ensure!(
                requested.properties.len() <= 64,
                "property selection limit exceeded"
            );
            return Ok(requested);
        }
        let mut requested = Self::all();
        requested.names_only = root.child(DAV, "propname").is_some();
        if let Some(include) = root.child(DAV, "include") {
            for child in include.children() {
                requested
                    .properties
                    .push((child.namespace.clone(), child.name.clone()));
            }
        }
        ensure!(
            requested.properties.len() <= 64,
            "property selection limit exceeded"
        );
        Ok(requested)
    }
    pub fn from_prop(node: &Node) -> Self {
        Self {
            properties: node
                .children()
                .map(|node| (node.namespace.clone(), node.name.clone()))
                .collect(),
            names_only: false,
            all_properties: false,
        }
    }
}

pub enum Target<'a> {
    Root,
    Principal,
    Principals,
    Resource(&'a Resource),
}

pub fn response(
    user: &User,
    target: Target<'_>,
    state: i64,
    requested: &Requested,
    data: Option<&str>,
) -> String {
    let location = match target {
        Target::Root => "/dav/".into(),
        Target::Principal => principal(user),
        Target::Principals => "/dav/principals/".into(),
        Target::Resource(node) => href(user, &node.path, node.collection),
    };
    let mut okay = String::new();
    let mut missing = String::new();
    for (namespace, name) in &requested.properties {
        let value = property(user, &target, state, namespace, name, data);
        let opening = format!("<p:{name} xmlns:p=\"{}\"", xml::escape(namespace));
        if let Some(value) = value {
            if requested.names_only {
                okay.push_str(&format!("{opening}/>"));
            } else {
                okay.push_str(&format!("{opening}>{value}</p:{name}>"));
            }
        } else {
            missing.push_str(&format!("{opening}/>"));
        }
    }
    if let Target::Resource(node) = &target {
        // allprop includes dead properties. Explicit requests are already rendered above.
        if requested.all_properties {
            if let Some(properties) = node.properties.as_object() {
                for value in properties.values() {
                    if let Ok(node) = serde_json::from_value::<Node>(value.clone()) {
                        if !requested
                            .properties
                            .iter()
                            .any(|(ns, name)| ns == &node.namespace && name == &node.name)
                        {
                            okay.push_str(&if requested.names_only {
                                format!(
                                    "<p:{} xmlns:p=\"{}\"/>",
                                    node.name,
                                    xml::escape(&node.namespace)
                                )
                            } else {
                                node.render()
                            });
                        }
                    }
                }
            }
        }
    }
    let mut result = format!("<d:response><d:href>{}</d:href>", xml::escape(&location));
    if !okay.is_empty() {
        result.push_str(&format!(
            "<d:propstat><d:prop>{okay}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
        ));
    }
    if !missing.is_empty() {
        result.push_str(&format!("<d:propstat><d:prop>{missing}</d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>"));
    }
    result.push_str("</d:response>");
    result
}

fn property(
    user: &User,
    target: &Target<'_>,
    state: i64,
    namespace: &str,
    name: &str,
    data: Option<&str>,
) -> Option<String> {
    let node = if let Target::Resource(node) = target {
        Some(*node)
    } else {
        None
    };
    let collection = node.is_none_or(|node| node.collection);
    let calendar = node.is_some_and(|node| node.collection && node.content_type == "text/calendar");
    let addressbook = node.is_some_and(|node| node.collection && node.content_type == "text/vcard");
    if let Some(node) = node {
        if let Some(value) = node.properties.get(format!("{namespace}|{name}")) {
            if let Ok(property) = serde_json::from_value::<Node>(value.clone()) {
                return Some(
                    property
                        .content
                        .iter()
                        .map(|part| match part {
                            xml::Content::Text(text) => xml::escape(text),
                            xml::Content::Element(node) => node.render(),
                        })
                        .collect::<String>(),
                );
            }
        }
    }
    Some(match (namespace,name) {
        (DAV,"displayname")=>xml::escape(node.map(|node|node.path.rsplit('/').next().unwrap_or(&node.path)).unwrap_or(&user.display_name)),
        (DAV,"resourcetype")=>if matches!(target,Target::Principal){"<d:principal/>".into()}else if calendar{"<d:collection/><c:calendar/>".into()}else if addressbook{"<d:collection/><a:addressbook/>".into()}else if collection{"<d:collection/>".into()}else{String::new()},
        (DAV,"getetag")=>xml::escape(&format!("\"{}\"",node?.etag)),
        (DAV,"getlastmodified")=>node?.modified_at.format("%a, %d %b %Y %H:%M:%S GMT").to_string(),
        (DAV,"creationdate")=>node?.created_at.to_rfc3339(),
        (DAV,"getcontentlength")=>node?.size.to_string(),
        (DAV,"getcontenttype")=>xml::escape(&node?.content_type),
        (DAV,"supportedlock") if node.is_some()=>"<d:lockentry><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype></d:lockentry><d:lockentry><d:lockscope><d:shared/></d:lockscope><d:locktype><d:write/></d:locktype></d:lockentry>".into(),
        (DAV,"lockdiscovery")=>node?.lock_discovery.clone(),
        (DAV,"current-user-principal"|"owner"|"principal-URL")=>format!("<d:href>{}</d:href>",principal(user)),
        (DAV,"principal-collection-set")=>"<d:href>/dav/principals/</d:href>".into(),
        (DAV,"current-user-privilege-set")=>"<d:privilege><d:read/></d:privilege><d:privilege><d:write/></d:privilege><d:privilege><d:read-current-user-privilege-set/></d:privilege>".into(),
        (DAV,"sync-token") if collection=>xml::escape(&token(user,node.map(|node|node.id).unwrap_or(user.id),state)),
        (CS,"getctag") if collection=>state.to_string(),
        (DAV,"supported-report-set")=>{
            let mut reports=String::new();if collection{reports.push_str("<d:supported-report><d:report><d:sync-collection/></d:report></d:supported-report>");}
            for name in if calendar{vec!["c:calendar-query","c:calendar-multiget","c:free-busy-query"]}else if addressbook{vec!["a:addressbook-query","a:addressbook-multiget"]}else{Vec::new()}{reports.push_str(&format!("<d:supported-report><d:report><{name}/></d:report></d:supported-report>"));}reports
        }
        (CAL,"calendar-home-set")=>format!("<d:href>{}</d:href>",href(user,"calendars",true)),
        (CARD,"addressbook-home-set")=>format!("<d:href>{}</d:href>",href(user,"addressbooks",true)),
        (CAL,"calendar-user-address-set")=>format!("<d:href>mailto:{}</d:href>",xml::escape(&user.email)),
        (CAL,"calendar-user-type")=>"INDIVIDUAL".into(),
        (CAL,"supported-calendar-component-set") if calendar=>"<c:comp name=\"VEVENT\"/><c:comp name=\"VTODO\"/>".into(),
        (CAL,"supported-calendar-data") if calendar=>"<c:calendar-data content-type=\"text/calendar\" version=\"2.0\"/>".into(),
        (CAL,"supported-collation-set") if calendar=>"<c:supported-collation>i;ascii-casemap</c:supported-collation><c:supported-collation>i;octet</c:supported-collation><c:supported-collation>i;unicode-casemap</c:supported-collation>".into(),
        (CARD,"supported-collation-set") if addressbook=>"<a:supported-collation>i;unicode-casemap</a:supported-collation><a:supported-collation>i;ascii-casemap</a:supported-collation><a:supported-collation>i;octet</a:supported-collation>".into(),
        (CARD,"supported-address-data") if addressbook=>"<a:address-data-type content-type=\"text/vcard\" version=\"3.0\"/><a:address-data-type content-type=\"text/vcard\" version=\"4.0\"/>".into(),
        (CAL,"calendar-data") if !collection&&node?.content_type=="text/calendar"=>xml::escape(data?),
        (CARD,"address-data") if !collection&&node?.content_type=="text/vcard"=>xml::escape(data?),
        _=>return None,
    })
}

pub fn multistatus(responses: &str, sync: Option<&str>) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"{CAL}\" xmlns:a=\"{CARD}\">{responses}{}</d:multistatus>",
        sync.map(|token| format!("<d:sync-token>{}</d:sync-token>", xml::escape(token)))
            .unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn propfind_resolves_namespaces_and_rejects_ambiguous_selection() {
        let requested=Requested::parse(br#"<propfind xmlns="DAV:"><prop><displayname/><x:calendar-home-set xmlns:x="urn:ietf:params:xml:ns:caldav"/></prop></propfind>"#).unwrap();
        assert_eq!(
            requested.properties[1],
            (CAL.into(), "calendar-home-set".into())
        );
        assert!(
            Requested::parse(br#"<propfind xmlns="DAV:"><prop/><allprop/></propfind>"#).is_err()
        );
    }
}
