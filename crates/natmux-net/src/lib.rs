#![warn(missing_docs)]

//! Network transport, identity key management, pairing tickets, ACL stores,
//! and configuration management for `natmux`.

pub mod account;
pub mod config;
pub mod endpoint;
pub mod error;
pub mod handshake;
pub mod keys;
pub mod pairing;
pub mod password;
pub mod support;
pub mod ticket;
#[cfg(windows)]
pub mod win_pipe;

pub use account::{PersonalAccount, merge_account_peers, verify_account_proof, verify_peer_record};
pub use config::{
    AclEntry, AclStore, AddressLookupMode, AllowlistRule, AuthSource, ClientConfig, ClientState,
    ConfigPaths, ExecPolicyConfig, FsConfig, HostConfig, HostLimits, HostState, HostUiConfig,
    MirrorPtyMode, PeersStore, RelayConfig, RelayModePreset, SavedPeer, ScreenConfig,
    ShellProfileConfig, ShellsConfig, init_client_state, init_host_state, parse_duration,
    resolve_config_dir, validate_peer_alias, write_atomic,
};
pub use endpoint::{
    ActiveConnectionRegistry, ConnectionStatsSummary, EndpointConfig, FramedBiStream,
    FramedRecvStream, FramedSendStream, NatmuxConnection, NatmuxEndpoint, PathInfo,
};
pub use error::{NetError, PairingError, PasswordError};
pub use handshake::{
    AuthenticatedPeer, ClientHandshakeOptions, ClientHandshakeOutcome, HostHandshakeGate,
    client_handshake, client_handshake_with_options, host_handshake,
};
pub use keys::{generate_secret_key, load_key, load_or_generate_key, save_key};
pub use pairing::{CreatedPairing, PairingManager};
pub use password::{
    PasswordAuthManager, clear_host_password, hash_password, set_host_password, verify_password,
};
pub use support::{
    RendezvousServer, SupportInvite, compute_support_offer_tag, decrypt_rendezvous_payload,
    encrypt_rendezvous_payload, format_short_code, generate_short_code, is_short_code,
    normalize_short_code, rendezvous_get, rendezvous_put, rendezvous_slot_id,
};
pub use ticket::{PairingTicket, render_qr_ascii, render_qr_compact};
#[cfg(windows)]
pub use win_pipe::create_owner_only_named_pipe;
