// Copyright 2022 Hannes Furmans
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]
#![warn(clippy::pedantic)]
#![deny(unsafe_code)]
//! Tor based transport for libp2p. Connect through the Tor network to TCP listeners
//! and optionally host an Arti v3 Onion Service for inbound peer-to-peer connections.
//!
//! # ⚠️ Misuse warning ⚠️ - read carefully before using
//! Although the sound of "Tor" might convey a sense of security it is *very* easy to misuse this
//! crate and leaking private information while using. Study libp2p carefully and try to make sure
//! you fully understand it's current limits regarding privacy. I.e. using identify might already
//! render this transport obsolete.
//!
//! This transport explicitly **doesn't** provide any enhanced privacy if it's just used like a regular transport.
//! Use with caution and at your own risk. **Don't** just blindly advertise Tor without fully understanding what you
//! are dealing with.
//!
//! ## Runtime
//!
//! This crate uses tokio with rustls for its runtime and TLS implementation.
//! No other combinations are supported.
//!
//! ## Example
//! ```no_run
//! use libp2p::core::{Endpoint, Transport, transport::{DialOpts, PortUse}};
//! # async fn test_func() -> Result<(), Box<dyn std::error::Error>> {
//! let address = "/dns/www.torproject.org/tcp/1000".parse()?;
//! let mut transport = libp2p_community_tor::TorTransport::bootstrapped().await?;
//! // we have achieved tor connection
//! let _conn = transport.dial(address, DialOpts { role: Endpoint::Dialer, port_use: PortUse::Reuse })?.await?;
//! # Ok(())
//! # }
//! # tokio_test::block_on(test_func());
//! ```

use arti_client::{
    config::{onion_service::OnionServiceConfigBuilder, TorClientConfigBuilder},
    TorClient, TorClientBuilder,
};
use futures::{future::BoxFuture, StreamExt};
use libp2p::{
    core::{
        multiaddr::Protocol,
        transport::{ListenerId, TransportEvent},
    },
    Multiaddr, Transport, TransportError,
};
use safelog::DisplayRedacted;
use std::{collections::HashMap, path::Path, sync::Arc};
use tokio::sync::{mpsc, oneshot};
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::tokio::TokioRustlsRuntime;

mod address;
mod provider;

use address::{dangerous_extract, onion_extract, safe_extract};
pub use address::{is_onion_domain, is_onion_multiaddr};
pub use provider::TokioTorStream;

pub type TorError = arti_client::Error;

/// Default virtual port exposed by an `AlterChat` Arti v3 onion service.
pub const DEFAULT_ONION_PORT: u16 = 4001;

/// Sentinel multiaddr passed to `Swarm::listen_on` to start hosting a v3 onion service.
pub const ONION_LISTEN_ADDR: &str = "/dns/local.onion/tcp/4001";

const ONION_SENTINEL_HOST: &str = "local.onion";
const ONION_PEER_PLACEHOLDER_ADDR: &str = "/dns/tor-peer.invalid/tcp/0";

enum ListenerEvent {
    NewAddress {
        id: ListenerId,
        listen_addr: Multiaddr,
    },
    Incoming {
        id: ListenerId,
        stream: Box<TokioTorStream>,
        local_addr: Multiaddr,
    },
    Closed {
        id: ListenerId,
        reason: Result<(), TorError>,
    },
}

pub struct TorTransport {
    // client is in an Arc, because without it the [`Transport::dial`] method can't be implemented,
    // due to lifetime issues. With the, eventual, stabilization of static async traits this issue
    // will be resolved.
    client: Arc<TorClient<TokioRustlsRuntime>>,
    /// The used conversion mode to resolve addresses. One probably shouldn't access this directly.
    /// The usage of [`TorTransport::with_address_conversion`] at construction is recommended.
    pub conversion_mode: AddressConversion,
    events_tx: mpsc::UnboundedSender<ListenerEvent>,
    events_rx: mpsc::UnboundedReceiver<ListenerEvent>,
    listeners: HashMap<ListenerId, oneshot::Sender<()>>,
}

/// Mode of address conversion.
/// Refer tor [`arti_client::TorAddr`](https://docs.rs/arti-client/latest/arti_client/struct.TorAddr.html) for details
#[derive(Debug, Clone, Copy, Hash, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressConversion {
    /// Uses only dns for address resolution (default).
    #[default]
    DnsOnly,
    /// Uses ip and dns for addresses.
    IpAndDns,
    /// Uses only `.onion` addresses (never intercepts clearnet DNS or IP addresses).
    OnionOnly,
}

impl TorTransport {
    /// Creates a new `TorClientBuilder`.
    ///
    /// Installs the `aws-lc-rs` rustls `CryptoProvider` as the process default
    /// if none has been installed yet: Arti's rustls runtime requires one.
    ///
    /// # Panics
    /// Panics if the current runtime is not a `TokioRustlsRuntime`.
    pub fn builder() -> TorClientBuilder<TokioRustlsRuntime> {
        install_crypto_provider();
        let runtime =
            TokioRustlsRuntime::current().expect("Couldn't get the current tokio rustls runtime");
        TorClient::with_runtime(runtime)
    }

    /// Creates a bootstrapped `TorTransport`
    ///
    /// # Errors
    /// Could return error emitted during Tor bootstrap by Arti.
    pub async fn bootstrapped() -> Result<Self, TorError> {
        let builder = Self::builder();
        let ret = Self::from_builder(&builder, AddressConversion::DnsOnly)?;
        ret.bootstrap().await?;
        Ok(ret)
    }

    /// Builds an unbootstrapped `TorTransport` whose state, cache, and onion-service
    /// keystore live strictly inside `state_dir` and `cache_dir` (for per-profile
    /// isolation, amnesic cleanup, and panic wipe).
    ///
    /// # Errors
    /// Returns an error if directories cannot be created or Arti configuration fails.
    pub fn from_directories(
        state_dir: &Path,
        cache_dir: &Path,
        conversion_mode: AddressConversion,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        ensure_private_dir(state_dir)?;
        ensure_private_dir(cache_dir)?;

        let mut cfg_builder = TorClientConfigBuilder::from_directories(state_dir, cache_dir);
        cfg_builder.address_filter().allow_onion_addrs(true);
        let config = cfg_builder.build()?;

        let builder = Self::builder().config(config);
        let transport = Self::from_builder(&builder, conversion_mode)?;
        Ok(transport)
    }

    /// Builds a `TorTransport` from an Arti `TorClientBuilder` but does not bootstrap it.
    ///
    /// # Errors
    /// Could return error emitted during creation of the `TorClient`.
    pub fn from_builder(
        builder: &TorClientBuilder<TokioRustlsRuntime>,
        conversion_mode: AddressConversion,
    ) -> Result<Self, TorError> {
        let client = builder.create_unbootstrapped()?;
        Ok(Self::from_client(client, conversion_mode))
    }

    /// Builds a `TorTransport` from an existing Arti `TorClient`.
    #[must_use]
    pub fn from_client(
        client: Arc<TorClient<TokioRustlsRuntime>>,
        conversion_mode: AddressConversion,
    ) -> Self {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        Self {
            client,
            conversion_mode,
            events_tx,
            events_rx,
            listeners: HashMap::new(),
        }
    }

    /// Bootstraps the `TorTransport` into the Tor network.
    ///
    /// # Errors
    /// Could return error emitted during bootstrap by Arti.
    pub async fn bootstrap(&self) -> Result<(), TorError> {
        self.client.bootstrap().await
    }

    /// Set the address conversion mode
    #[must_use]
    pub fn with_address_conversion(mut self, conversion_mode: AddressConversion) -> Self {
        self.conversion_mode = conversion_mode;
        self
    }
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Parses the sentinel onion listen multiaddr (`/dns/local.onion/tcp/<port>`).
fn parse_onion_listen_port(addr: &Multiaddr) -> Option<u16> {
    let mut protocols = addr.iter();
    let (Protocol::Dns(host) | Protocol::Dns4(host) | Protocol::Dns6(host)) = protocols.next()?
    else {
        return None;
    };
    if !host.as_ref().eq_ignore_ascii_case(ONION_SENTINEL_HOST) {
        return None;
    }
    let Protocol::Tcp(port) = protocols.next()? else {
        return None;
    };
    if port == 0 || protocols.next().is_some() {
        return None;
    }
    Some(port)
}

async fn run_onion_listener(
    client: Arc<TorClient<TokioRustlsRuntime>>,
    id: ListenerId,
    port: u16,
    events_tx: mpsc::UnboundedSender<ListenerEvent>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    // Wait for Tor bootstrap (or cancellation).
    let bootstrapped = tokio::select! {
        _ = &mut shutdown_rx => return,
        res = client.bootstrap() => res,
    };
    if let Err(err) = bootstrapped {
        tracing::warn!(%err, "Arti bootstrap failed; onion listener stopped");
        let _ = events_tx.send(ListenerEvent::Closed {
            id,
            reason: Err(err),
        });
        return;
    }

    let Ok(nickname) = "alterchat".parse() else {
        let _ = events_tx.send(ListenerEvent::Closed { id, reason: Ok(()) });
        return;
    };
    let Ok(svc_config) = OnionServiceConfigBuilder::default()
        .nickname(nickname)
        .build()
    else {
        let _ = events_tx.send(ListenerEvent::Closed { id, reason: Ok(()) });
        return;
    };

    let launched = match client.launch_onion_service(svc_config) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            tracing::warn!("Onion service disabled in Arti configuration");
            let _ = events_tx.send(ListenerEvent::Closed { id, reason: Ok(()) });
            return;
        }
        Err(err) => {
            tracing::warn!(%err, "Failed to launch Arti onion service");
            let _ = events_tx.send(ListenerEvent::Closed {
                id,
                reason: Err(err),
            });
            return;
        }
    };

    let (running_service, rend_requests) = launched;
    let Some(hsid) = running_service.onion_address() else {
        tracing::warn!("Arti onion service started without an HsId");
        let _ = events_tx.send(ListenerEvent::Closed { id, reason: Ok(()) });
        return;
    };

    let onion_host = hsid.display_unredacted().to_string();
    let Ok(listen_addr) = format!("/dns/{onion_host}/tcp/{port}").parse::<Multiaddr>() else {
        let _ = events_tx.send(ListenerEvent::Closed { id, reason: Ok(()) });
        return;
    };

    tracing::info!(port, "Arti v3 onion service ready");
    let _ = events_tx.send(ListenerEvent::NewAddress {
        id,
        listen_addr: listen_addr.clone(),
    });

    let mut stream_requests = Box::pin(tor_hsservice::handle_rend_requests(rend_requests));
    loop {
        let next_req = tokio::select! {
            _ = &mut shutdown_rx => break,
            req = stream_requests.next() => req,
        };
        let Some(stream_req) = next_req else {
            break;
        };

        let allowed = matches!(
            stream_req.request(),
            IncomingStreamRequest::Begin(begin) if begin.port().get() == port
        );
        if !allowed {
            let _ = stream_req
                .reject(End::new_with_reason(EndReason::DONE))
                .await;
            continue;
        }

        let tx = events_tx.clone();
        let local_addr = listen_addr.clone();
        tokio::spawn(async move {
            match stream_req.accept(Connected::new_empty()).await {
                Ok(data_stream) => {
                    let _ = tx.send(ListenerEvent::Incoming {
                        id,
                        stream: Box::new(TokioTorStream::from(data_stream)),
                        local_addr,
                    });
                }
                Err(err) => {
                    tracing::debug!(%err, "Failed to accept incoming onion stream");
                }
            }
        });
    }

    drop(running_service);
    let _ = events_tx.send(ListenerEvent::Closed { id, reason: Ok(()) });
}

/// Installs the `aws-lc-rs` provider as the process-wide rustls default unless
/// the application already installed one. Idempotent.
fn install_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Losing a race against another installer is fine: some provider is
        // installed either way.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

impl Transport for TorTransport {
    type Output = TokioTorStream;
    type Error = TorError;
    type Dial = BoxFuture<'static, Result<Self::Output, Self::Error>>;
    type ListenerUpgrade = futures::future::Ready<Result<Self::Output, Self::Error>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        let Some(port) = parse_onion_listen_port(&addr) else {
            return Err(TransportError::MultiaddrNotSupported(addr));
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        self.listeners.insert(id, shutdown_tx);

        let client = self.client.clone();
        let events_tx = self.events_tx.clone();
        tokio::spawn(run_onion_listener(client, id, port, events_tx, shutdown_rx));
        Ok(())
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.listeners.remove(&id).is_some()
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        _opts: libp2p::core::transport::DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        // AlterChat: only `<host>/tcp/<port>[/p2p/<id>]` or `/onion3/<addr>:<port>[/p2p/<id>]`.
        // Without this check a relay circuit address (`.../p2p/<relay>/p2p-circuit/p2p/<peer>`)
        // would be dialed as a plain connection to the relay instead of being left
        // to the relay transport.
        let base_len = if matches!(addr.iter().next(), Some(Protocol::Onion3(_))) {
            1
        } else {
            2
        };
        if addr
            .iter()
            .skip(base_len)
            .any(|p| !matches!(p, Protocol::P2p(_)))
        {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }

        let maybe_tor_addr = match self.conversion_mode {
            AddressConversion::DnsOnly => safe_extract(&addr),
            AddressConversion::IpAndDns => dangerous_extract(&addr),
            AddressConversion::OnionOnly => onion_extract(&addr),
        };

        let tor_address =
            maybe_tor_addr.ok_or(TransportError::MultiaddrNotSupported(addr.clone()))?;
        let onion_client = self.client.clone();

        Ok(Box::pin(async move {
            // Ensure Arti is bootstrapped before dialing (idempotent if already ready).
            onion_client.bootstrap().await?;
            let stream = onion_client.connect(tor_address).await?;

            tracing::debug!(%addr, "Established connection to peer through Tor");

            Ok(stream.into())
        }))
    }

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        match self.events_rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(event)) => match event {
                ListenerEvent::NewAddress { id, listen_addr } => {
                    std::task::Poll::Ready(TransportEvent::NewAddress {
                        listener_id: id,
                        listen_addr,
                    })
                }
                ListenerEvent::Incoming {
                    id,
                    stream,
                    local_addr,
                } => {
                    let send_back_addr = ONION_PEER_PLACEHOLDER_ADDR
                        .parse()
                        .unwrap_or_else(|_| Multiaddr::empty());
                    std::task::Poll::Ready(TransportEvent::Incoming {
                        listener_id: id,
                        upgrade: futures::future::ready(Ok(*stream)),
                        local_addr,
                        send_back_addr,
                    })
                }
                ListenerEvent::Closed { id, reason } => {
                    self.listeners.remove(&id);
                    std::task::Poll::Ready(TransportEvent::ListenerClosed {
                        listener_id: id,
                        reason,
                    })
                }
            },
            std::task::Poll::Ready(None) | std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_onion_listen_port_accepts_only_sentinel() {
        assert_eq!(
            parse_onion_listen_port(&ONION_LISTEN_ADDR.parse().unwrap()),
            Some(DEFAULT_ONION_PORT)
        );
        assert_eq!(
            parse_onion_listen_port(&"/dns/local.onion/tcp/9000".parse().unwrap()),
            Some(9000)
        );
        for rejected in [
            "/ip4/0.0.0.0/tcp/0",
            "/ip4/127.0.0.1/tcp/4001",
            "/dns/local.onion/tcp/0",
            "/dns/example.com/tcp/4001",
            "/dns/local.onion/tcp/4001/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN",
        ] {
            assert_eq!(
                parse_onion_listen_port(&rejected.parse().unwrap()),
                None,
                "{rejected} must not trigger onion listener"
            );
        }
    }

    #[tokio::test]
    async fn onion_only_transport_rejects_clearnet_and_relay_dials() {
        let dir = std::env::temp_dir().join(format!(
            "alterchat_tor_transport_test_{}",
            std::process::id()
        ));
        let state = dir.join("state");
        let cache = dir.join("cache");
        let mut transport =
            TorTransport::from_directories(&state, &cache, AddressConversion::OnionOnly)
                .expect("unbootstrapped TorTransport should build offline");

        let opts = libp2p::core::transport::DialOpts {
            role: libp2p::core::Endpoint::Dialer,
            port_use: libp2p::core::transport::PortUse::Reuse,
        };

        for non_onion in [
            "/ip4/127.0.0.1/tcp/4001",
            "/dns4/example.com/tcp/4001",
            "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN/p2p-circuit/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN",
        ] {
            let res = transport.dial(non_onion.parse().unwrap(), opts);
            assert!(
                matches!(res, Err(TransportError::MultiaddrNotSupported(_))),
                "{non_onion} must be rejected by OnionOnly TorTransport"
            );
        }

        // Valid .onion dial must be accepted (returned future is not polled, so no network hit).
        let valid_onion: Multiaddr =
            "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
                .parse()
                .unwrap();
        assert!(transport.dial(valid_onion, opts).is_ok());

        // Non-sentinel listen address must be rejected cleanly.
        assert!(matches!(
            transport.listen_on(ListenerId::next(), "/ip4/0.0.0.0/tcp/0".parse().unwrap()),
            Err(TransportError::MultiaddrNotSupported(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
