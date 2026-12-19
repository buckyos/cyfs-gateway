//! Transport settings shared by every TCP leg and TLS server of the gateway.

use rustls::crypto::CryptoProvider;
use tokio::net::TcpStream;

/// Crypto provider for every TLS / QUIC server the gateway runs.
///
/// rustls picks the key-exchange group by a fixed strength ranking (PQ
/// hybrids, then secp384r1, then X25519 / secp256r1) over the groups both
/// sides support. It does not look at which groups the client sent key
/// shares for. The ring provider has no PQ hybrid, so with its default list
/// any client that merely lists secp384r1 gets secp384r1 picked. Browsers,
/// curl and OpenSSL all list it but only send an X25519 share, so every full
/// handshake paid a HelloRetryRequest: one extra round trip, about 55-60 ms
/// through a relay.
///
/// Leaving secp384r1 out makes the server choose between X25519 and
/// secp256r1, in the client's order, and the client's first flight already
/// carries a share for its first choice.
pub fn tls_server_crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
    ];
    provider
}

/// Disable Nagle's algorithm on a gateway TCP leg.
///
/// Everything the gateway carries is already batched by its writer: TLS
/// flights, HTTP/2 frames, RTCP AEAD records. With Nagle on, a small write
/// that follows another small write is held until the peer ACKs the first
/// one, and a peer with nothing to send back delays that ACK (40 ms on
/// Linux, up to 200 ms on Windows). On a relayed path this turned a request
/// that arrived in two packets into an extra 50-65 ms, and added about one
/// round trip to the tail of every TLS handshake.
pub fn enable_tcp_nodelay(stream: &TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        debug!("cannot set TCP_NODELAY: {}", e);
    }
}
