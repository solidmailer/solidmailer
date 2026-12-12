//! Accepted Execute requests keep their own admission through execution and
//! response consumption. Dropping the body cancels the worker and its context.
use super::session::{Fault, Operation};
use anyhow::Result;
use axum::{
    body::{Body, Bytes},
    response::Response,
};
use futures::Stream;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinHandle,
};

const PERIOD: Duration = Duration::from_secs(15);
struct ReservedReply {
    bytes: Vec<u8>,
    _admission: Arc<OwnedSemaphorePermit>,
}
impl AsRef<[u8]> for ReservedReply {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
struct Progress {
    receiver: mpsc::Receiver<Bytes>,
    task: JoinHandle<()>,
    operation: Option<Operation>,
    slot: Option<Arc<OwnedSemaphorePermit>>,
    terminal: Arc<AtomicU8>,
    ended: bool,
}
impl Stream for Progress {
    type Item = io::Result<Bytes>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        match this.receiver.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(bytes))),
            Poll::Ready(None) => {
                this.ended = true;
                let state = this.terminal.load(Ordering::Acquire);
                if let Some(mut operation) = this.operation.take() {
                    if state == 1 {
                        operation.complete();
                    }
                }
                this.slot.take();
                if state == 0 {
                    Poll::Ready(Some(Err(io::Error::other(
                        "MAPI execution was interrupted",
                    ))))
                } else {
                    Poll::Ready(None)
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
impl Drop for Progress {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub(super) fn response(
    execution: impl Future<Output = Result<Vec<u8>>> + Send + 'static,
    operation: Option<Operation>,
    admission: OwnedSemaphorePermit,
) -> Response {
    let slot = Arc::new(admission);
    let worker_slot = slot.clone();
    let terminal = Arc::new(AtomicU8::new(0));
    let worker_terminal = terminal.clone();
    // At most two progress chunks or one progress chunk and the bounded final
    // ROP reply can be queued. A slow reader cannot grow this channel.
    let (sender, receiver) = mpsc::channel(2);
    sender
        .try_send(Bytes::from_static(b"PROCESSING\r\n"))
        .expect("empty channel");
    let started = Instant::now();
    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let task = tokio::spawn(async move {
        let admission = worker_slot;
        let mut execution = std::pin::pin!(execution);
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + PERIOD, PERIOD);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let result = loop {
            tokio::select! {
                biased;
                _ = sender.closed() => return,
                result = &mut execution => break result,
                _ = interval.tick() => {
                    // Pending output is expendable under backpressure; the
                    // execution and its total deadline must keep advancing.
                    let _ = sender.try_send(Bytes::from_static(b"PENDING\r\n"));
                }
            }
        };
        let (code, body) = match result {
            Ok(bytes) => {
                worker_terminal.store(1, Ordering::Release);
                (0, bytes)
            }
            Err(error) => {
                let code = error
                    .downcast_ref::<Fault>()
                    .map(|fault| fault.0)
                    .unwrap_or(1);
                if !error.is::<Fault>() {
                    tracing::error!(error=%error, "MAPI execution failed");
                }
                worker_terminal.store(2, Ordering::Release);
                (code, b"MAPI request could not be completed.".to_vec())
            }
        };
        let diagnostic = if code == 0 {
            ""
        } else {
            "Content-Type: text/html; charset=utf-8\r\n"
        };
        let mut final_bytes = format!(
            "DONE\r\nX-ResponseCode: {code}\r\nX-ElapsedTime: {}\r\nX-StartTime: {timestamp}\r\n{diagnostic}\r\n",
            started.elapsed().as_millis()
        ).into_bytes();
        final_bytes.extend_from_slice(&body);
        // Hyper can retain a chunk after polling the body's EOF. Attach the
        // admission to the allocation so a slow socket still consumes a slot.
        let bytes = Bytes::from_owner(ReservedReply {
            bytes: final_bytes,
            _admission: admission,
        });
        let _ = sender.send(bytes).await;
    });
    Response::new(Body::from_stream(Progress {
        receiver,
        task,
        operation,
        slot: Some(slot),
        terminal,
        ended: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::mapi::{
        identifiers::Identity,
        session::{Endpoint, Registry},
    };
    use futures::StreamExt;
    use tokio::sync::{Semaphore, oneshot};
    use uuid::Uuid;

    #[tokio::test]
    async fn completed_bodies_keep_admission_and_abandoned_bodies_cancel_their_context() {
        let registry = Registry::default();
        let owner = Identity {
            mailbox: Uuid::new_v4(),
            replica: Uuid::new_v4(),
        };
        let token = registry
            .create(owner, None, Endpoint::Mail, 1252, Uuid::new_v4())
            .unwrap();
        let session = registry.get(&token, owner, None, Endpoint::Mail).unwrap();
        let slots = Arc::new(Semaphore::new(1));
        let (started, ready) = oneshot::channel();
        let body = response(
            async move {
                let _ = started.send(());
                Ok(vec![42; 262144])
            },
            Some(session.operation()),
            slots.clone().acquire_owned().await.unwrap(),
        );
        ready.await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(
            slots.available_permits(),
            0,
            "an unconsumed completed response released admission"
        );
        let mut chunks = body.into_body().into_data_stream();
        assert_eq!(
            chunks.next().await.unwrap().unwrap(),
            b"PROCESSING\r\n".as_slice()
        );
        let bytes = chunks.next().await.unwrap().unwrap();
        assert!(bytes.starts_with(b"DONE\r\nX-ResponseCode: 0\r\n"));
        assert_eq!(&bytes[bytes.len() - 262144..], vec![42; 262144]);
        assert!(chunks.next().await.is_none());
        assert!(
            session.enter().is_ok(),
            "a fully consumed successful response invalidated its context"
        );
        let retained = bytes.slice(..16);
        drop(bytes);
        assert_eq!(
            slots.available_permits(),
            0,
            "a chunk retained by the socket writer lost its admission"
        );
        drop(retained);
        tokio::time::timeout(Duration::from_secs(1), async {
            while slots.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        struct OnDrop(Option<oneshot::Sender<()>>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }
        let (dropped, canceled) = oneshot::channel();
        let (started, ready) = oneshot::channel();
        let body = response(
            async move {
                let _guard = OnDrop(Some(dropped));
                let _ = started.send(());
                std::future::pending::<Result<Vec<u8>>>().await
            },
            Some(session.operation()),
            slots.clone().acquire_owned().await.unwrap(),
        );
        ready.await.unwrap();
        drop(body);
        tokio::time::timeout(Duration::from_secs(1), canceled)
            .await
            .unwrap()
            .unwrap();
        assert!(
            session.enter().is_err(),
            "dropping a response left its context usable"
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while slots.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
