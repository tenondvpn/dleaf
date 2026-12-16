// The custom handshake header, the shadowsocks salt and the first data chunk must leave in ONE write, so the first TCP
// segment is "header + salt + data" and its length is set by the data, not a lone 40-51 byte header.
//
// A sink records every write() the stream makes on the inner transport; each write is what can become a TCP segment.
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use leaf::proxy::shadowsocks::shadow::ShadowedStream;

#[derive(Clone, Default)]
struct Sink {
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
}
impl AsyncWrite for Sink {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.writes.lock().unwrap().push(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> { Poll::Ready(Ok(())) }
}
impl AsyncRead for Sink {
    fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> { Poll::Pending }
}

const CIPHER: &str = "chacha20-ietf-poly1305";

#[tokio::test]
async fn header_salt_and_first_chunk_leave_in_one_write() {
    let sink = Sink::default();
    let header: Vec<u8> = (0u8..44).collect(); // stands in for the 40-51 byte custom header
    let mut s = ShadowedStream::new(sink.clone(), CIPHER, "pw").unwrap();
    s.set_prefix(header.clone());
    s.write_all(b"hello-first-chunk").await.unwrap();
    s.write_all(b"second chunk").await.unwrap();

    let w = sink.writes.lock().unwrap().clone();
    assert!(w.len() >= 2, "two application writes produce at least two chunks: {:?}", w.iter().map(|x| x.len()).collect::<Vec<_>>());
    // first write = header + salt(32) + sealed length(2+16) + sealed payload(17+16)
    let expect_first = header.len() + 32 + (2 + 16) + (b"hello-first-chunk".len() + 16);
    assert_eq!(w[0].len(), expect_first, "the first write must carry header + salt + the first chunk, got {:?}", w.iter().map(|x| x.len()).collect::<Vec<_>>());
    assert_eq!(&w[0][..header.len()], &header[..], "the header is the very first bytes");
    // and nothing was written before it
    assert!(w[0].len() > header.len() + 32);
}

#[tokio::test]
async fn without_a_prefix_nothing_changes() {
    let sink = Sink::default();
    let mut s = ShadowedStream::new(sink.clone(), CIPHER, "pw").unwrap();
    s.write_all(b"abc").await.unwrap();
    let w = sink.writes.lock().unwrap().clone();
    // unchanged behaviour: salt first, then the chunk
    assert_eq!(w[0].len(), 32, "{:?}", w.iter().map(|x| x.len()).collect::<Vec<_>>());
}
