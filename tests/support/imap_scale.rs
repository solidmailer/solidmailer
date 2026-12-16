//! Exercise real IMAP, owner fences and PostgreSQL indexes. Re-use the same
//! immutable MIME for the ordinary copies to bound CI disk consumption.
use super::{Fixture, message};
use solidmailer::{net::Wire, protocols::imap, tls::TlsManager};
use tokio::{net::TcpListener, process::Command};

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Python"]
async fn fifty_thousand_message_mailbox() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let m = f.app.mailbox_named(u.id, "INBOX").await.unwrap();
    let (first, _) = f
        .app
        .append(u.id, m.id, message("writer@outside.test"), vec![], None)
        .await
        .unwrap();
    for i in 0..50i64 {
        let start = 2 + i * 1000;
        let end = (start + 999).min(49999);
        sqlx::query("WITH inserted AS(
          INSERT INTO messages(id,owner_id,blob_id,thread_id,size,subject,from_address)
            SELECT gen_random_uuid(),m.owner_id,m.blob_id,m.thread_id,m.size,m.subject,m.from_address
            FROM messages m CROSS JOIN generate_series($3::bigint,$4::bigint) WHERE m.id=$1 RETURNING id)
          INSERT INTO mailbox_messages(mailbox_id,message_id,uid,recent) SELECT $2,id,$3+row_number() OVER()-1,false FROM inserted")
            .bind(first).bind(m.id).bind(start).bind(end).execute(&f.app.pool).await.unwrap();
    }
    sqlx::query("UPDATE mailboxes SET uid_next=50000 WHERE id=$1")
        .bind(m.id)
        .execute(&f.app.pool)
        .await
        .unwrap();
    let raw = "From: writer@outside.test\r\nSubject: Find this\r\n\r\nOnly needle92817\r\n";
    let (_, uid) = f
        .app
        .append(u.id, m.id, raw.as_bytes().to_vec(), vec![], None)
        .await
        .unwrap();
    assert_eq!(uid, 50000);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = TlsManager::open(&f.app.config).await.unwrap();
    let app = f.app.clone();
    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        imap::connection(app, tls, Wire::plain(stream, peer))
            .await
            .unwrap();
    });
    let child=Command::new("python3").arg("-c").arg(r#"
import imaplib,ssl,sys,time
c=imaplib.IMAP4('127.0.0.1',int(sys.argv[1]),timeout=90)
c.starttls(ssl._create_unverified_context())
c.login('admin@example.test','correct admin test password')
start=time.monotonic()
assert c.select()[1]==[b'50000']
selected=time.monotonic()
assert c.uid('SEARCH',None,'BODY','needle92817')[1]==[b'50000']
searched=time.monotonic()
assert c.uid('FETCH','50000','(UID FLAGS MODSEQ)')[0]=='OK'
fetched=time.monotonic()
assert c.uid('STORE','50000','+FLAGS',r'(\Seen)')[0]=='OK'
assert c.uid('SEARCH',None,'SEEN')[1]==[b'50000']
print('50k IMAP timings in seconds',dict(select=selected-start,body=searched-selected,fetch=fetched-searched))
c.logout()
"#).arg(port.to_string()).status().await.unwrap();
    assert!(child.success());
    server.await.unwrap();
    f.close().await;
}
