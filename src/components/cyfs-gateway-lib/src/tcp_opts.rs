//! Transport settings shared by every TCP leg and TLS server of the gateway.

use rustls::crypto::CryptoProvider;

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
