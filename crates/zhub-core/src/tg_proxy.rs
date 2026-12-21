use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{KeyIvInit, StreamCipher};
use base64::Engine as _;
use rand::RngCore;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::error::{ZhubError, ZhubResult};
use crate::types::{TgProxySettings, TgProxyStatus, TgProxyTestReport};

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xEF, 0xEF, 0xEF, 0xEF];
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xEE, 0xEE, 0xEE, 0xEE];
pub const PROTO_TAG_SECURE: [u8; 4] = [0xDD, 0xDD, 0xDD, 0xDD];

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_WS_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_MTPROTO_PACKET_BYTES: usize = 16 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const CF_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const IO_BUF_SIZE: usize = 64 * 1024;

/// Encoded built-in CF proxy domains from `Flowseal/tg-ws-proxy` v1.12.0.
const CFPROXY_ENC: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

static TG_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

#[allow(deprecated)]
fn tg_tls_connector() -> &'static TlsConnector {
    TG_TLS_CONNECTOR.get_or_init(|| {
        crate::init_crypto_provider();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("valid default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(config))
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn elapsed_ms(since: Instant) -> u32 {
    since.elapsed().as_millis().min(u32::MAX as u128) as u32
}

/// Decodes an obfuscated `Flowseal/tg-ws-proxy` CF proxy domain entry.
pub fn decode_cf_domain(encoded: &str) -> String {
    if !encoded.ends_with(".com") {
        return encoded.to_string();
    }
    let stem = &encoded[..encoded.len() - 4];
    let shift = stem.bytes().filter(|b| b.is_ascii_alphabetic()).count() as i32;
    let mut out = String::with_capacity(stem.len() + 6);
    for ch in stem.chars() {
        if ch.is_ascii_lowercase() {
            let v = ((ch as i32 - 'a' as i32 - shift).rem_euclid(26)) as u8 + b'a';
            out.push(v as char);
        } else if ch.is_ascii_uppercase() {
            let v = ((ch as i32 - 'A' as i32 - shift).rem_euclid(26)) as u8 + b'A';
            out.push(v as char);
        } else {
            out.push(ch);
        }
    }
    out.push_str(".co.uk");
    out
}

/// Returns the decoded built-in CF proxy domains from `Flowseal/tg-ws-proxy`.
pub fn default_cf_domains() -> Vec<String> {
    CFPROXY_ENC.iter().map(|s| decode_cf_domain(s)).collect()
}

pub fn generate_secret_hex() -> String {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

pub fn validate_and_normalize_secret(raw: &str) -> ZhubResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let stripped = if trimmed.len() == 34 && trimmed.starts_with("dd") {
        &trimmed[2..]
    } else {
        trimmed.as_str()
    };
    if stripped.len() != 32 || !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ZhubError::validation(
            "secret",
            "TG proxy secret must be exactly 32 hexadecimal characters",
        ));
    }
    Ok(stripped.to_string())
}

pub fn validate_bind_host(raw: &str) -> ZhubResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("host", "Bind host cannot be empty"));
    }
    let ip: IpAddr = trimmed.parse().map_err(|_| {
        ZhubError::validation(
            "host",
            format!("Bind host must be a valid IP address (e.g. 127.0.0.1 or 0.0.0.0): {trimmed:?}"),
        )
    })?;
    Ok(ip.to_string())
}

pub fn validate_custom_cf_domains(domains: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in domains {
        for piece in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let d = piece
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if d.is_empty() || d.len() > 253 || !d.contains('.') {
                continue;
            }
            let valid = !d.starts_with('.')
                && !d.ends_with('.')
                && d.split('.').all(|lbl| {
                    !lbl.is_empty()
                        && lbl.len() <= 63
                        && !lbl.starts_with('-')
                        && !lbl.ends_with('-')
                        && lbl
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if valid && seen.insert(d.clone()) {
                out.push(d);
            }
        }
    }
    out
}

pub fn build_proxy_links(host: &str, port: u16, secret: &str) -> (String, String) {
    let display_host = if host == "0.0.0.0" || host == "::" || host.is_empty() {
        "127.0.0.1"
    } else {
        host
    };
    let tg_link = format!("tg://proxy?server={display_host}&port={port}&secret=dd{secret}");
    let tme_link = format!("https://t.me/proxy?server={display_host}&port={port}&secret=dd{secret}");
    (tg_link, tme_link)
}

fn phone_address(ip: std::net::Ipv4Addr) -> bool {
    ip.is_private() && ip.octets() != [172, 29, 209, 1] // Never advertise zh-tun.
}

#[cfg(windows)]
fn windows_lan_address() -> Option<std::net::Ipv4Addr> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, IpDadStatePreferred},
    };
    // SAFETY: IP Helper allocates NumEntries IPv4 rows. Copy the selected address
    // before freeing the table. Never return a reference into the table.
    unsafe {
        let mut table = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let best = rows.iter().filter_map(|row| {
            if row.SkipAsSource != 0 || row.DadState != IpDadStatePreferred { return None; }
            let ip = std::net::Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            if !phone_address(ip) { return None; }
            let mut adapter: MIB_IF_ROW2 = std::mem::zeroed();
            adapter.InterfaceIndex = row.InterfaceIndex;
            if GetIfEntry2(&mut adapter) != 0 || adapter.OperStatus != 1 { return None; }
            let priority = match adapter.Type {
                IF_TYPE_IEEE80211 => 0,
                IF_TYPE_ETHERNET_CSMACD if adapter.InterfaceAndOperStatusFlags._bitfield & 1 != 0 => 1,
                _ => return None,
            };
            Some((priority, ip))
        }).min();
        FreeMibTable(table.cast());
        best.map(|(_, ip)| ip)
    }
}

pub fn detect_lan_ipv4() -> Option<String> {
    #[cfg(windows)]
    if let Some(ip) = windows_lan_address() {
        return Some(ip.to_string());
    }
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if phone_address(ip) => Some(ip.to_string()),
        _ => None,
    }
}

/// Default Telegram DC WebSocket IP redirects (DC2 & DC4 -> 149.154.167.220).
pub fn dc_ws_redirect_ip(dc_id: u16) -> Option<&'static str> {
    match dc_id {
        2 | 4 => Some("149.154.167.220"),
        _ => None,
    }
}

/// Default Telegram DC direct TCP fallback IPs.
pub fn dc_default_tcp_ip(dc_id: u16) -> Option<&'static str> {
    match dc_id {
        1 => Some("149.154.175.50"),
        2 => Some("149.154.167.51"),
        3 => Some("149.154.175.100"),
        4 => Some("149.154.167.91"),
        5 => Some("149.154.171.5"),
        203 => Some("91.105.192.100"),
        _ => None,
    }
}

/// Returns candidate Telegram WebSocket hostnames for `(dc_id, is_media)`.
pub fn ws_domains(dc_id: u16, is_media: bool) -> Vec<String> {
    let eff = if dc_id == 203 { 2 } else { dc_id };
    if is_media {
        vec![
            format!("kws{eff}-1.web.telegram.org"),
            format!("kws{eff}.web.telegram.org"),
        ]
    } else {
        vec![format!("kws{eff}.web.telegram.org")]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeInfo {
    pub dc_idx: i16,
    pub dc_id: u16,
    pub is_media: bool,
    pub is_test_dc: bool,
    pub proto_tag: [u8; 4],
    pub dec_prekey_and_iv: [u8; 48],
}

/// Validates and decodes an incoming 64-byte MTProto obfuscated2 client handshake.
pub fn try_handshake(handshake: &[u8; 64], secret: &[u8; 16]) -> Option<HandshakeInfo> {
    let mut dec_prekey_and_iv = [0u8; 48];
    dec_prekey_and_iv.copy_from_slice(&handshake[8..56]);

    let mut hasher = Sha256::new();
    hasher.update(&dec_prekey_and_iv[0..32]);
    hasher.update(secret);
    let dec_key: [u8; 32] = hasher.finalize().into();

    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&dec_prekey_and_iv[32..48]);

    let mut decrypted = *handshake;
    let mut cipher = Aes256Ctr::new(&dec_key.into(), &dec_iv.into());
    cipher.apply_keystream(&mut decrypted);

    let mut proto_tag = [0u8; 4];
    proto_tag.copy_from_slice(&decrypted[56..60]);
    if proto_tag != PROTO_TAG_ABRIDGED
        && proto_tag != PROTO_TAG_INTERMEDIATE
        && proto_tag != PROTO_TAG_SECURE
    {
        return None;
    }

    let dc_idx = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    let is_media = dc_idx < 0;
    let mut dc_id = dc_idx.unsigned_abs();
    let is_test_dc = if dc_id >= 10000 {
        dc_id -= 10000;
        true
    } else {
        false
    };
    if dc_id == 0 {
        return None;
    }

    Some(HandshakeInfo {
        dc_idx,
        dc_id,
        is_media,
        is_test_dc,
        proto_tag,
        dec_prekey_and_iv,
    })
}

/// Generates a 64-byte raw MTProto obfuscated2 init frame for Telegram upstream servers,
/// avoiding reserved leading byte patterns.
pub fn generate_relay_init(proto_tag: [u8; 4], dc_idx: i16) -> [u8; 64] {
    let mut rng = rand::thread_rng();
    let mut rnd = [0u8; 64];
    loop {
        rng.fill_bytes(&mut rnd);
        if rnd[0] == 0xEF {
            continue;
        }
        let first4 = &rnd[0..4];
        if first4 == b"HEAD"
            || first4 == b"POST"
            || first4 == b"GET "
            || first4 == b"OPTI"
            || first4 == &PROTO_TAG_INTERMEDIATE
            || first4 == &PROTO_TAG_SECURE
            || first4 == &[0x16, 0x03, 0x01, 0x02]
        {
            continue;
        }
        if rnd[4..8] == [0, 0, 0, 0] {
            continue;
        }
        break;
    }

    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(&rnd[8..40]);
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&rnd[40..56]);

    let mut plain_full = rnd;
    plain_full[56..60].copy_from_slice(&proto_tag);
    plain_full[60..62].copy_from_slice(&dc_idx.to_le_bytes());

    let mut cipher = Aes256Ctr::new(&enc_key.into(), &enc_iv.into());
    cipher.apply_keystream(&mut plain_full);

    let mut result = rnd;
    result[56..64].copy_from_slice(&plain_full[56..64]);
    result
}

/// Bidirectional AES-256-CTR cipher pair for re-encrypting MTProto traffic between
/// client (with user secret) and Telegram upstream (raw relay key).
pub struct CryptoCtx {
    pub clt_dec: Aes256Ctr,
    pub clt_enc: Aes256Ctr,
    pub tg_enc: Aes256Ctr,
    pub tg_dec: Aes256Ctr,
}

impl CryptoCtx {
    pub fn new(dec_prekey_and_iv: &[u8; 48], secret: &[u8; 16], relay_init: &[u8; 64]) -> Self {
        // Client decryptor: SHA256(prekey || secret), fast-forwarded 64 bytes
        let mut h_dec = Sha256::new();
        h_dec.update(&dec_prekey_and_iv[0..32]);
        h_dec.update(secret);
        let clt_dec_key: [u8; 32] = h_dec.finalize().into();
        let mut clt_dec_iv = [0u8; 16];
        clt_dec_iv.copy_from_slice(&dec_prekey_and_iv[32..48]);
        let mut clt_dec = Aes256Ctr::new(&clt_dec_key.into(), &clt_dec_iv.into());
        let mut zeros = [0u8; 64];
        clt_dec.apply_keystream(&mut zeros);

        // Client encryptor: reversed prekey_and_iv hashed with secret, NOT fast-forwarded
        let mut rev_clt = [0u8; 48];
        for i in 0..48 {
            rev_clt[i] = dec_prekey_and_iv[47 - i];
        }
        let mut h_enc = Sha256::new();
        h_enc.update(&rev_clt[0..32]);
        h_enc.update(secret);
        let clt_enc_key: [u8; 32] = h_enc.finalize().into();
        let mut clt_enc_iv = [0u8; 16];
        clt_enc_iv.copy_from_slice(&rev_clt[32..48]);
        let clt_enc = Aes256Ctr::new(&clt_enc_key.into(), &clt_enc_iv.into());

        // Upstream Telegram encryptor: raw relay key/iv, fast-forwarded 64 bytes
        let mut tg_enc_key = [0u8; 32];
        tg_enc_key.copy_from_slice(&relay_init[8..40]);
        let mut tg_enc_iv = [0u8; 16];
        tg_enc_iv.copy_from_slice(&relay_init[40..56]);
        let mut tg_enc = Aes256Ctr::new(&tg_enc_key.into(), &tg_enc_iv.into());
        let mut zeros2 = [0u8; 64];
        tg_enc.apply_keystream(&mut zeros2);

        // Upstream Telegram decryptor: reversed relay key/iv, NOT fast-forwarded
        let mut rev_tg = [0u8; 48];
        for i in 0..48 {
            rev_tg[i] = relay_init[55 - i];
        }
        let mut tg_dec_key = [0u8; 32];
        tg_dec_key.copy_from_slice(&rev_tg[0..32]);
        let mut tg_dec_iv = [0u8; 16];
        tg_dec_iv.copy_from_slice(&rev_tg[32..48]);
        let tg_dec = Aes256Ctr::new(&tg_dec_key.into(), &tg_dec_iv.into());

        Self {
            clt_dec,
            clt_enc,
            tg_enc,
            tg_dec,
        }
    }
}

/// Splits a decrypted MTProto client byte stream into discrete MTProto transport packets
/// so each message can be transmitted in its own RFC 6455 binary WebSocket frame.
pub struct MsgSplitter {
    proto_tag: [u8; 4],
    buf: Vec<u8>,
}

impl MsgSplitter {
    pub fn new(proto_tag: [u8; 4]) -> Self {
        Self {
            proto_tag,
            buf: Vec::with_capacity(8192),
        }
    }

    pub fn push(&mut self, data: &[u8]) -> ZhubResult<Vec<Vec<u8>>> {
        self.buf.extend_from_slice(data);
        let mut packets = Vec::new();

        loop {
            if self.buf.is_empty() {
                break;
            }
            let total_len = if self.proto_tag == PROTO_TAG_ABRIDGED {
                let first = self.buf[0] & 0x7F;
                if first < 0x7F {
                    1 + (first as usize) * 4
                } else {
                    if self.buf.len() < 4 {
                        break;
                    }
                    let words = (self.buf[1] as usize)
                        | ((self.buf[2] as usize) << 8)
                        | ((self.buf[3] as usize) << 16);
                    4 + words * 4
                }
            } else {
                // Intermediate (0xEEEEEEEE) and Padded Intermediate (0xDDDDDDDD)
                if self.buf.len() < 4 {
                    break;
                }
                let raw_len =
                    u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
                let payload_len = (raw_len & 0x7FFF_FFFF) as usize;
                4 + payload_len
            };

            if total_len > MAX_MTPROTO_PACKET_BYTES {
                return Err(ZhubError::Network(format!(
                    "MTProto packet length {total_len} exceeds 16 MiB safety limit"
                )));
            }
            if self.buf.len() < total_len {
                break;
            }
            let pkt: Vec<u8> = self.buf.drain(..total_len).collect();
            packets.push(pkt);
        }

        Ok(packets)
    }
}

enum WsTransport {
    Tls(Box<TlsStream<TcpStream>>),
    Plain(TcpStream),
}

impl AsyncRead for WsTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Tls(s) => Pin::new(s).poll_read(cx, buf),
            WsTransport::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            WsTransport::Tls(s) => Pin::new(s).poll_write(cx, buf),
            WsTransport::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Tls(s) => Pin::new(s).poll_flush(cx),
            WsTransport::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Tls(s) => Pin::new(s).poll_shutdown(cx),
            WsTransport::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Encodes an RFC 6455 WebSocket frame (optionally masked for client->server frames).
pub fn encode_ws_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let len = payload.len();
    let header_extra = if len < 126 {
        0
    } else if len <= 65535 {
        2
    } else {
        8
    };
    let mask_bytes = if mask { 4 } else { 0 };
    let mut frame = Vec::with_capacity(2 + header_extra + mask_bytes + len);
    frame.push(0x80 | (opcode & 0x0F)); // FIN = 1

    let mask_bit = if mask { 0x80 } else { 0x00 };
    if len < 126 {
        frame.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if mask {
        let mut mask_key = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask_key);
        frame.extend_from_slice(&mask_key);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask_key[i & 3]);
        }
    } else {
        frame.extend_from_slice(payload);
    }
    frame
}

struct WsWriter {
    inner: WriteHalf<WsTransport>,
}

impl WsWriter {
    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> ZhubResult<()> {
        let frame = encode_ws_frame(opcode, payload, true);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }

    async fn send_binary(&mut self, payload: &[u8]) -> ZhubResult<()> {
        self.send_frame(0x02, payload).await
    }

    async fn send_pong(&mut self, payload: &[u8]) -> ZhubResult<()> {
        self.send_frame(0x0A, payload).await
    }

    async fn send_close(&mut self) -> ZhubResult<()> {
        self.send_frame(0x08, &[]).await
    }
}

struct WsReader {
    inner: ReadHalf<WsTransport>,
    buf: Vec<u8>,
}

impl WsReader {
    async fn read_exact_buffered(&mut self, count: usize) -> ZhubResult<Vec<u8>> {
        while self.buf.len() < count {
            let mut chunk = [0u8; 8192];
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                return Err(ZhubError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WebSocket stream closed unexpectedly",
                )));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        Ok(self.buf.drain(..count).collect())
    }

    async fn read_one_frame(&mut self) -> ZhubResult<(bool, u8, Vec<u8>)> {
        let hdr = self.read_exact_buffered(2).await?;
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7F;

        let payload_len: usize = if len_code < 126 {
            len_code as usize
        } else if len_code == 126 {
            let ext = self.read_exact_buffered(2).await?;
            u16::from_be_bytes([ext[0], ext[1]]) as usize
        } else {
            let ext = self.read_exact_buffered(8).await?;
            let raw = u64::from_be_bytes([
                ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
            ]);
            usize::try_from(raw)
                .map_err(|_| ZhubError::Network("WebSocket frame length overflow".to_string()))?
        };

        if payload_len > MAX_WS_MESSAGE_BYTES {
            return Err(ZhubError::Network(format!(
                "WebSocket frame length {payload_len} exceeds 32 MiB limit"
            )));
        }

        let mask_key = if masked {
            let m = self.read_exact_buffered(4).await?;
            Some([m[0], m[1], m[2], m[3]])
        } else {
            None
        };

        let mut payload = if payload_len > 0 {
            self.read_exact_buffered(payload_len).await?
        } else {
            Vec::new()
        };

        if let Some(m) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }

        Ok((fin, opcode, payload))
    }

    /// Reads the next complete binary/text WebSocket message, handling fragmented frames,
    /// Ping->Pong, and Close cleanly. Returns `Ok(None)` on clean Close/EOF.
    async fn recv_message(&mut self, writer: &Arc<AsyncMutex<WsWriter>>) -> ZhubResult<Option<Vec<u8>>> {
        let mut assembled: Option<Vec<u8>> = None;

        loop {
            let (fin, opcode, payload) = match self.read_one_frame().await {
                Ok(v) => v,
                Err(ZhubError::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };

            match opcode {
                0x08 => {
                    // Close
                    let _ = writer.lock().await.send_close().await;
                    return Ok(None);
                }
                0x09 => {
                    // Ping -> reply Pong
                    let _ = writer.lock().await.send_pong(&payload).await;
                }
                0x0A => {
                    // Pong -> ignore
                }
                0x01 | 0x02 => {
                    if fin {
                        return Ok(Some(payload));
                    }
                    assembled = Some(payload);
                }
                0x00 => {
                    // Continuation
                    if let Some(ref mut acc) = assembled {
                        if acc.len().saturating_add(payload.len()) > MAX_WS_MESSAGE_BYTES {
                            return Err(ZhubError::Network(
                                "Fragmented WebSocket message exceeds 32 MiB limit".to_string(),
                            ));
                        }
                        acc.extend_from_slice(&payload);
                        if fin {
                            return Ok(assembled.take());
                        }
                    }
                }
                _ => {
                    // Unknown opcode
                    return Err(ZhubError::Network(format!(
                        "Unsupported WebSocket opcode: 0x{opcode:02x}"
                    )));
                }
            }
        }
    }
}

pub struct RawWebSocket {
    reader: WsReader,
    writer: Arc<AsyncMutex<WsWriter>>,
}

impl RawWebSocket {
    /// Connects to `connect_host:port` (using `sni_and_host` for TLS SNI and HTTP `Host` header),
    /// sends an HTTP/1.1 WebSocket Upgrade to `path` (`/apiws` or `/apiws_test`), and verifies HTTP 101.
    pub async fn connect(
        connect_host: &str,
        sni_and_host: &str,
        path: &str,
        use_tls: bool,
        timeout: Duration,
    ) -> ZhubResult<Self> {
        let port: u16 = if use_tls { 443 } else { 80 };
        let addr_str = format!("{connect_host}:{port}");

        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr_str))
            .await
            .map_err(|_| ZhubError::Network(format!("TCP connect timeout to {addr_str}")))?
            .map_err(|e| ZhubError::Network(format!("TCP connect failed to {addr_str}: {e}")))?;
        let _ = tcp.set_nodelay(true);

        let mut transport = if use_tls {
            let server_name = ServerName::try_from(sni_and_host.to_string()).map_err(|_| {
                ZhubError::validation("sni", format!("Invalid TLS SNI domain: {sni_and_host:?}"))
            })?;
            let tls = tokio::time::timeout(timeout, tg_tls_connector().connect(server_name, tcp))
                .await
                .map_err(|_| ZhubError::Network(format!("TLS handshake timeout ({sni_and_host})")))?
                .map_err(|e| {
                    ZhubError::Network(format!("TLS handshake failed ({sni_and_host}): {e}"))
                })?;
            WsTransport::Tls(Box::new(tls))
        } else {
            WsTransport::Plain(tcp)
        };

        let mut key_raw = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_raw);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {sni_and_host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             Origin: https://web.telegram.org\r\n\
             User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36\r\n\
             \r\n"
        );

        tokio::time::timeout(timeout, async {
            transport.write_all(req.as_bytes()).await?;
            transport.flush().await
        })
        .await
        .map_err(|_| ZhubError::Network("WebSocket upgrade write timeout".to_string()))?
        .map_err(|e| ZhubError::Network(format!("WebSocket upgrade write failed: {e}")))?;

        // Read HTTP response headers up to \r\n\r\n, preserving any trailing WS frame bytes
        let mut resp_buf = Vec::with_capacity(1024);
        let header_end = tokio::time::timeout(timeout, async {
            let mut tmp = [0u8; 2048];
            loop {
                let n = transport.read(&mut tmp).await?;
                if n == 0 {
                    return Err(ZhubError::Network(
                        "Connection closed before HTTP 101 upgrade response".to_string(),
                    ));
                }
                resp_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(pos + 4);
                }
                if resp_buf.len() > MAX_HTTP_HEADER_BYTES {
                    return Err(ZhubError::Network(
                        "HTTP upgrade response header exceeded 16 KiB".to_string(),
                    ));
                }
            }
        })
        .await
        .map_err(|_| ZhubError::Network("WebSocket upgrade response timeout".to_string()))??;

        let status_line = String::from_utf8_lossy(&resp_buf[..header_end])
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();

        if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
            return Err(ZhubError::Network(format!(
                "WebSocket upgrade rejected ({sni_and_host}): {status_line}"
            )));
        }

        let leftover = resp_buf.split_off(header_end);
        let (rh, wh) = tokio::io::split(transport);
        Ok(Self {
            reader: WsReader {
                inner: rh,
                buf: leftover,
            },
            writer: Arc::new(AsyncMutex::new(WsWriter { inner: wh })),
        })
    }

    pub async fn send_binary(&self, payload: &[u8]) -> ZhubResult<()> {
        self.writer.lock().await.send_binary(payload).await
    }

    pub async fn close(&self) {
        let _ = self.writer.lock().await.send_close().await;
    }

    fn into_parts(self) -> (WsReader, Arc<AsyncMutex<WsWriter>>) {
        (self.reader, self.writer)
    }
}

#[derive(Default)]
struct TgProxyStats {
    running: AtomicBool,
    active_connections: AtomicU64,
    total_connections: AtomicU64,
    ws_connections: AtomicU64,
    cf_connections: AtomicU64,
    tcp_connections: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    last_error: StdRwLock<Option<String>>,
}

impl TgProxyStats {
    fn set_error(&self, err: Option<String>) {
        if let Ok(mut slot) = self.last_error.write() {
            *slot = err;
        }
    }

    fn get_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }
}

struct RunningProxy {
    cancel: CancellationToken,
    accept_task: JoinHandle<()>,
    bound_addr: SocketAddr,
}

pub struct TgProxyRuntime {
    stats: Arc<TgProxyStats>,
    running: AsyncMutex<Option<RunningProxy>>,
}

impl Default for TgProxyRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl TgProxyRuntime {
    pub fn new() -> Self {
        Self {
            stats: Arc::new(TgProxyStats::default()),
            running: AsyncMutex::new(None),
        }
    }

    pub fn is_running(&self) -> bool {
        self.stats.running.load(Ordering::Relaxed)
    }

    pub fn status(&self, settings: &TgProxySettings) -> TgProxyStatus {
        let (tg_link, tme_link) = build_proxy_links(&settings.host, settings.port, &settings.secret);
        let lan_enabled = settings.host == "0.0.0.0" || settings.host == "::";
        let lan_ip = if lan_enabled { detect_lan_ipv4() } else { None };
        let (lan_tg_link, lan_tme_link) = if lan_enabled {
            match lan_ip.as_deref() {
                Some(ip) => {
                    let (ltg, ltme) = build_proxy_links(ip, settings.port, &settings.secret);
                    (Some(ltg), Some(ltme))
                }
                None => (None, None),
            }
        } else {
            (None, None)
        };
        TgProxyStatus {
            running: self.stats.running.load(Ordering::Relaxed),
            host: settings.host.clone(),
            port: settings.port,
            secret: settings.secret.clone(),
            tg_link,
            tme_link,
            lan_ip,
            lan_tg_link,
            lan_tme_link,
            active_connections: self.stats.active_connections.load(Ordering::Relaxed),
            total_connections: self.stats.total_connections.load(Ordering::Relaxed),
            ws_connections: self.stats.ws_connections.load(Ordering::Relaxed),
            cf_connections: self.stats.cf_connections.load(Ordering::Relaxed),
            tcp_connections: self.stats.tcp_connections.load(Ordering::Relaxed),
            bytes_up: self.stats.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.stats.bytes_down.load(Ordering::Relaxed),
            last_error: self.stats.get_error(),
            settings: settings.clone(),
        }
    }

    pub async fn start(&self, settings: &TgProxySettings) -> ZhubResult<SocketAddr> {
        let host = validate_bind_host(&settings.host)?;
        if settings.port == 0 {
            return Err(ZhubError::validation("port", "Port must be between 1 and 65535"));
        }
        let secret_hex = validate_and_normalize_secret(&settings.secret)?;
        let secret_vec = hex::decode(&secret_hex).map_err(|_| {
            ZhubError::validation("secret", "Invalid hexadecimal TG proxy secret")
        })?;
        let mut secret = [0u8; 16];
        secret.copy_from_slice(&secret_vec);

        let mut guard = self.running.lock().await;
        if let Some(prev) = guard.take() {
            prev.cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), prev.accept_task).await;
            self.stats.running.store(false, Ordering::Relaxed);
        }

        let bind_addr = format!("{host}:{}", settings.port);
        let listener = match TcpListener::bind(&bind_addr).await {
            Ok(l) => l,
            Err(err) => {
                let msg = format!("Failed to bind TG WS Proxy on {bind_addr}: {err}");
                self.stats.set_error(Some(msg.clone()));
                self.stats.running.store(false, Ordering::Relaxed);
                return Err(ZhubError::Network(msg));
            }
        };
        let bound_addr = listener.local_addr()?;

        self.stats.set_error(None);
        self.stats.running.store(true, Ordering::Relaxed);

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let stats = Arc::clone(&self.stats);
        let fallback_cfproxy = settings.fallback_cfproxy;
        let cf_domains: Arc<Vec<String>> = Arc::new(if !settings.custom_cf_domains.is_empty() {
            validate_custom_cf_domains(settings.custom_cf_domains.clone())
        } else {
            default_cf_domains()
        });

        let accept_task = tokio::spawn(async move {
            tracing::info!("TG WS Proxy listening on {bound_addr}");
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => {
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let conn_stats = Arc::clone(&stats);
                                let conn_cancel = loop_cancel.child_token();
                                let conn_cf = Arc::clone(&cf_domains);
                                tokio::spawn(async move {
                                    handle_client_connection(
                                        stream,
                                        secret,
                                        fallback_cfproxy,
                                        conn_cf,
                                        conn_stats,
                                        conn_cancel,
                                    )
                                    .await;
                                });
                            }
                            Err(err) => {
                                tracing::warn!("TG WS Proxy accept error: {err}");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
            stats.running.store(false, Ordering::Relaxed);
            tracing::info!("TG WS Proxy stopped ({bound_addr})");
        });

        *guard = Some(RunningProxy {
            cancel,
            accept_task,
            bound_addr,
        });

        Ok(bound_addr)
    }

    pub async fn stop(&self) {
        let mut guard = self.running.lock().await;
        if let Some(prev) = guard.take() {
            prev.cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), prev.accept_task).await;
        }
        self.stats.running.store(false, Ordering::Relaxed);
    }

    pub async fn bound_addr(&self) -> Option<SocketAddr> {
        self.running.lock().await.as_ref().map(|r| r.bound_addr)
    }
}

struct ActiveConnGuard(Arc<TgProxyStats>);

impl ActiveConnGuard {
    fn new(stats: Arc<TgProxyStats>) -> Self {
        stats.active_connections.fetch_add(1, Ordering::Relaxed);
        stats.total_connections.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

enum UpstreamRoute {
    DirectWs(RawWebSocket),
    CfWs(RawWebSocket),
    DirectTcp(TcpStream),
}

async fn connect_upstream_route(
    info: &HandshakeInfo,
    fallback_cfproxy: bool,
    cf_domains: &[String],
) -> Option<UpstreamRoute> {
    let ws_path = if info.is_test_dc {
        "/apiws_test"
    } else {
        "/apiws"
    };

    // 1. Primary: Direct TLS+WS to Telegram (pinned redirect IP for DC2/DC4 or domain:443)
    let domains = ws_domains(info.dc_id, info.is_media);
    let pinned_ip = if !info.is_test_dc {
        dc_ws_redirect_ip(info.dc_id)
    } else {
        None
    };

    for domain in &domains {
        let connect_host = pinned_ip.unwrap_or(domain.as_str());
        if let Ok(ws) = RawWebSocket::connect(
            connect_host,
            domain,
            ws_path,
            true,
            UPSTREAM_CONNECT_TIMEOUT,
        )
        .await
        {
            return Some(UpstreamRoute::DirectWs(ws));
        }
    }

    // 2. Fallback 1: Cloudflare Proxy WS (TLS 443, then plain port 80)
    if fallback_cfproxy && !cf_domains.is_empty() {
        let eff_dc = if info.dc_id == 203 { 2 } else { info.dc_id };
        let sub_prefix = if info.is_media {
            format!("kws{eff_dc}-1")
        } else {
            format!("kws{eff_dc}")
        };

        for cf_domain in cf_domains.iter().take(4) {
            let cf_host = format!("{sub_prefix}.{cf_domain}");
            if let Ok(ws) =
                RawWebSocket::connect(&cf_host, &cf_host, ws_path, true, CF_CONNECT_TIMEOUT).await
            {
                return Some(UpstreamRoute::CfWs(ws));
            }
            if let Ok(ws) =
                RawWebSocket::connect(&cf_host, &cf_host, ws_path, false, CF_CONNECT_TIMEOUT).await
            {
                return Some(UpstreamRoute::CfWs(ws));
            }
        }
    }

    // 3. Fallback 2: Direct TCP MTProto relay to DC_DEFAULT_IPS[dc]:443
    if let Some(ip) = dc_default_tcp_ip(info.dc_id) {
        let addr = format!("{ip}:443");
        if let Ok(Ok(stream)) =
            tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(&addr)).await
        {
            let _ = stream.set_nodelay(true);
            return Some(UpstreamRoute::DirectTcp(stream));
        }
    }

    None
}

async fn handle_client_connection(
    mut client: TcpStream,
    secret: [u8; 16],
    fallback_cfproxy: bool,
    cf_domains: Arc<Vec<String>>,
    stats: Arc<TgProxyStats>,
    cancel: CancellationToken,
) {
    let _guard = ActiveConnGuard::new(Arc::clone(&stats));

    let mut handshake = [0u8; 64];
    let read_res = tokio::select! {
        _ = cancel.cancelled() => return,
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut handshake)) => res,
    };

    if !matches!(read_res, Ok(Ok(_))) {
        return;
    }

    let Some(info) = try_handshake(&handshake, &secret) else {
        tracing::debug!("TG WS Proxy rejected invalid MTProto obfuscated2 handshake");
        return;
    };

    let relay_init = generate_relay_init(info.proto_tag, info.dc_idx);
    let crypto = CryptoCtx::new(&info.dec_prekey_and_iv, &secret, &relay_init);

    let route = tokio::select! {
        _ = cancel.cancelled() => return,
        r = connect_upstream_route(&info, fallback_cfproxy, &cf_domains) => r,
    };

    let Some(route) = route else {
        tracing::debug!("TG WS Proxy: all upstream routes failed for DC{}", info.dc_id);
        return;
    };

    match route {
        UpstreamRoute::DirectWs(ws) => {
            stats.ws_connections.fetch_add(1, Ordering::Relaxed);
            let _ = relay_ws(client, ws, relay_init, info.proto_tag, crypto, stats, cancel).await;
        }
        UpstreamRoute::CfWs(ws) => {
            stats.cf_connections.fetch_add(1, Ordering::Relaxed);
            let _ = relay_ws(client, ws, relay_init, info.proto_tag, crypto, stats, cancel).await;
        }
        UpstreamRoute::DirectTcp(upstream) => {
            stats.tcp_connections.fetch_add(1, Ordering::Relaxed);
            let _ = relay_tcp(client, upstream, relay_init, crypto, stats, cancel).await;
        }
    }
}

async fn relay_ws(
    client: TcpStream,
    ws: RawWebSocket,
    relay_init: [u8; 64],
    proto_tag: [u8; 4],
    crypto: CryptoCtx,
    stats: Arc<TgProxyStats>,
    cancel: CancellationToken,
) -> ZhubResult<()> {
    // First binary frame carries the 64-byte MTProto obfuscated2 relay_init header
    ws.send_binary(&relay_init).await?;
    stats.bytes_up.fetch_add(64, Ordering::Relaxed);

    let (mut ws_reader, ws_writer) = ws.into_parts();
    let (mut clt_read, mut clt_write) = client.into_split();

    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = crypto;

    let writer_up = Arc::clone(&ws_writer);
    let stats_up = Arc::clone(&stats);
    let up_fut = async move {
        let mut splitter = MsgSplitter::new(proto_tag);
        let mut buf = vec![0u8; IO_BUF_SIZE];
        loop {
            let n = clt_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let slice = &mut buf[..n];
            clt_dec.apply_keystream(slice);
            let packets = splitter.push(slice)?;
            for mut pkt in packets {
                let len = pkt.len() as u64;
                tg_enc.apply_keystream(&mut pkt);
                writer_up.lock().await.send_binary(&pkt).await?;
                stats_up.bytes_up.fetch_add(len, Ordering::Relaxed);
            }
        }
        Ok::<(), ZhubError>(())
    };

    let writer_down = Arc::clone(&ws_writer);
    let stats_down = Arc::clone(&stats);
    let down_fut = async move {
        while let Some(mut msg) = ws_reader.recv_message(&writer_down).await? {
            if msg.is_empty() {
                continue;
            }
            let len = msg.len() as u64;
            tg_dec.apply_keystream(&mut msg);
            clt_enc.apply_keystream(&mut msg);
            clt_write.write_all(&msg).await?;
            stats_down.bytes_down.fetch_add(len, Ordering::Relaxed);
        }
        let _ = clt_write.shutdown().await;
        Ok::<(), ZhubError>(())
    };

    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = up_fut => {}
        _ = down_fut => {}
    }

    let _ = ws_writer.lock().await.send_close().await;
    Ok(())
}

async fn relay_tcp(
    client: TcpStream,
    mut upstream: TcpStream,
    relay_init: [u8; 64],
    crypto: CryptoCtx,
    stats: Arc<TgProxyStats>,
    cancel: CancellationToken,
) -> ZhubResult<()> {
    upstream.write_all(&relay_init).await?;
    stats.bytes_up.fetch_add(64, Ordering::Relaxed);

    let (mut clt_read, mut clt_write) = client.into_split();
    let (mut up_read, mut up_write) = upstream.into_split();

    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = crypto;

    let stats_up = Arc::clone(&stats);
    let up_fut = async move {
        let mut buf = vec![0u8; IO_BUF_SIZE];
        loop {
            let n = clt_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let slice = &mut buf[..n];
            clt_dec.apply_keystream(slice);
            tg_enc.apply_keystream(slice);
            up_write.write_all(slice).await?;
            stats_up.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = up_write.shutdown().await;
        Ok::<(), ZhubError>(())
    };

    let stats_down = Arc::clone(&stats);
    let down_fut = async move {
        let mut buf = vec![0u8; IO_BUF_SIZE];
        loop {
            let n = up_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let slice = &mut buf[..n];
            tg_dec.apply_keystream(slice);
            clt_enc.apply_keystream(slice);
            clt_write.write_all(slice).await?;
            stats_down.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = clt_write.shutdown().await;
        Ok::<(), ZhubError>(())
    };

    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = up_fut => {}
        _ = down_fut => {}
    }

    Ok(())
}

async fn probe_dc_ws(connect_ip: &str, domain: &str) -> (bool, Option<u32>, String) {
    let start = Instant::now();
    match RawWebSocket::connect(connect_ip, domain, "/apiws", true, Duration::from_secs(5)).await {
        Ok(ws) => {
            let ms = elapsed_ms(start);
            ws.close().await;
            (true, Some(ms), format!("HTTP 101 WebSocket OK ({ms} ms)"))
        }
        Err(err) => (false, None, err.to_string().chars().take(120).collect()),
    }
}

async fn probe_cf_fallback(settings: &TgProxySettings) -> (bool, Option<u32>, Option<String>) {
    if !settings.fallback_cfproxy {
        return (false, None, None);
    }
    let domains = if !settings.custom_cf_domains.is_empty() {
        validate_custom_cf_domains(settings.custom_cf_domains.clone())
    } else {
        default_cf_domains()
    };

    for base_domain in domains.iter().take(3) {
        let cf_host = format!("kws2.{base_domain}");
        let start = Instant::now();
        if let Ok(ws) =
            RawWebSocket::connect(&cf_host, &cf_host, "/apiws", true, Duration::from_secs(4)).await
        {
            let ms = elapsed_ms(start);
            ws.close().await;
            return (true, Some(ms), Some(base_domain.clone()));
        }
    }
    (false, None, domains.first().cloned())
}

async fn probe_local_listener(host: &str, port: u16) -> bool {
    let connect_host = if host == "0.0.0.0" {
        "127.0.0.1"
    } else if host == "::" {
        "::1"
    } else {
        host
    };
    let addr = format!("{connect_host}:{port}");
    matches!(
        tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(&addr)).await,
        Ok(Ok(_))
    )
}

/// Probes real Telegram WebSocket endpoints (DC2 & DC4), optional CF fallback domain,
/// and local proxy TCP listener reachability concurrently.
pub async fn test_tg_proxy(settings: &TgProxySettings) -> TgProxyTestReport {
    let ((dc2_ws_ok, dc2_ms, dc2_detail), (dc4_ws_ok, dc4_ms, dc4_detail), (cf_ok, cf_ms, cf_domain), local_listening) =
        tokio::join!(
            probe_dc_ws("149.154.167.220", "kws2.web.telegram.org"),
            probe_dc_ws("149.154.167.220", "kws4.web.telegram.org"),
            probe_cf_fallback(settings),
            probe_local_listener(&settings.host, settings.port),
        );

    let ok = dc2_ws_ok || dc4_ws_ok || cf_ok;
    TgProxyTestReport {
        ok,
        dc2_ws_ok,
        dc2_ms,
        dc2_detail,
        dc4_ws_ok,
        dc4_ms,
        dc4_detail,
        cf_ok,
        cf_ms,
        cf_domain,
        local_listening,
        tested_at: now_unix_secs(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_handshake(secret: &[u8; 16], proto_tag: [u8; 4], dc_idx: i16) -> [u8; 64] {
        let mut rng = rand::thread_rng();
        let mut rnd = [0u8; 64];
        rng.fill_bytes(&mut rnd);
        rnd[0] = 0x42; // avoid reserved 0xEF

        let mut h = Sha256::new();
        h.update(&rnd[8..40]);
        h.update(secret);
        let key: [u8; 32] = h.finalize().into();
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&rnd[40..56]);

        let mut plain = rnd;
        plain[56..60].copy_from_slice(&proto_tag);
        plain[60..62].copy_from_slice(&dc_idx.to_le_bytes());

        let mut cipher = Aes256Ctr::new(&key.into(), &iv.into());
        cipher.apply_keystream(&mut plain);

        let mut out = rnd;
        out[56..64].copy_from_slice(&plain[56..64]);
        out
    }

    #[test]
    fn handshake_relay_init_and_crypto_ctx_roundtrip() {
        let secret_hex = generate_secret_hex();
        assert_eq!(secret_hex.len(), 32);
        let secret_bytes = hex::decode(&secret_hex).unwrap();
        let mut secret = [0u8; 16];
        secret.copy_from_slice(&secret_bytes);

        // Media DC -4 -> dc_id=4, is_media=true, is_test_dc=false
        let hs = build_client_handshake(&secret, PROTO_TAG_SECURE, -4);
        let info = try_handshake(&hs, &secret).expect("valid handshake");
        assert_eq!(info.dc_idx, -4);
        assert_eq!(info.dc_id, 4);
        assert!(info.is_media);
        assert!(!info.is_test_dc);
        assert_eq!(info.proto_tag, PROTO_TAG_SECURE);

        // Test DC 10002 -> dc_id=2, is_test_dc=true
        let hs_test = build_client_handshake(&secret, PROTO_TAG_INTERMEDIATE, 10002);
        let info_test = try_handshake(&hs_test, &secret).expect("valid test dc handshake");
        assert_eq!(info_test.dc_id, 2);
        assert!(info_test.is_test_dc);
        assert!(!info_test.is_media);

        // Wrong secret fails handshake cleanly
        let bad_secret = [0xAAu8; 16];
        assert!(try_handshake(&hs, &bad_secret).is_none());

        // Relay init avoids reserved prefixes and decrypts cleanly with raw key/iv
        let relay_init = generate_relay_init(PROTO_TAG_SECURE, -4);
        assert_ne!(relay_init[0], 0xEF);
        assert_ne!(&relay_init[4..8], &[0, 0, 0, 0]);
        let mut tg_key = [0u8; 32];
        tg_key.copy_from_slice(&relay_init[8..40]);
        let mut tg_iv = [0u8; 16];
        tg_iv.copy_from_slice(&relay_init[40..56]);
        let mut dec_relay = relay_init;
        let mut tg_server_dec = Aes256Ctr::new(&tg_key.into(), &tg_iv.into());
        tg_server_dec.apply_keystream(&mut dec_relay);
        assert_eq!(&dec_relay[56..60], &PROTO_TAG_SECURE);
        assert_eq!(i16::from_le_bytes([dec_relay[60], dec_relay[61]]), -4);

        // CryptoCtx end-to-end client -> proxy -> Telegram server -> proxy -> client
        let mut ctx = CryptoCtx::new(&info.dec_prekey_and_iv, &secret, &relay_init);

        // Simulate client encrypting a payload after its 64-byte handshake
        let mut h_clt_tx = Sha256::new();
        h_clt_tx.update(&hs[8..40]);
        h_clt_tx.update(&secret);
        let clt_tx_key: [u8; 32] = h_clt_tx.finalize().into();
        let mut clt_tx_iv = [0u8; 16];
        clt_tx_iv.copy_from_slice(&hs[40..56]);
        let mut clt_tx = Aes256Ctr::new(&clt_tx_key.into(), &clt_tx_iv.into());
        let mut skip = [0u8; 64];
        clt_tx.apply_keystream(&mut skip);

        let plaintext_up = b"hello-telegram-mtproto-upload";
        let mut wire_up = plaintext_up.to_vec();
        clt_tx.apply_keystream(&mut wire_up);

        // Proxy decrypts from client and re-encrypts for Telegram
        ctx.clt_dec.apply_keystream(&mut wire_up);
        assert_eq!(&wire_up, plaintext_up);
        ctx.tg_enc.apply_keystream(&mut wire_up);

        // Telegram server decrypts with tg_server_dec (already fast-forwarded 64 bytes)
        tg_server_dec.apply_keystream(&mut wire_up);
        assert_eq!(&wire_up, plaintext_up);

        // Reverse direction: Telegram server -> proxy -> client
        let mut rev_tg = [0u8; 48];
        for i in 0..48 {
            rev_tg[i] = relay_init[55 - i];
        }
        let mut tg_srv_enc_k = [0u8; 32];
        tg_srv_enc_k.copy_from_slice(&rev_tg[0..32]);
        let mut tg_srv_enc_iv = [0u8; 16];
        tg_srv_enc_iv.copy_from_slice(&rev_tg[32..48]);
        let mut tg_srv_enc = Aes256Ctr::new(&tg_srv_enc_k.into(), &tg_srv_enc_iv.into());

        let plaintext_down = b"hello-client-mtproto-download";
        let mut wire_down = plaintext_down.to_vec();
        tg_srv_enc.apply_keystream(&mut wire_down);

        // Proxy decrypts from Telegram and re-encrypts for client
        ctx.tg_dec.apply_keystream(&mut wire_down);
        assert_eq!(&wire_down, plaintext_down);
        ctx.clt_enc.apply_keystream(&mut wire_down);

        // Client decrypts using reversed prekey_and_iv + secret (NOT fast-forwarded)
        let mut rev_clt = [0u8; 48];
        for i in 0..48 {
            rev_clt[i] = hs[55 - i];
        }
        let mut h_clt_rx = Sha256::new();
        h_clt_rx.update(&rev_clt[0..32]);
        h_clt_rx.update(&secret);
        let clt_rx_key: [u8; 32] = h_clt_rx.finalize().into();
        let mut clt_rx_iv = [0u8; 16];
        clt_rx_iv.copy_from_slice(&rev_clt[32..48]);
        let mut clt_rx = Aes256Ctr::new(&clt_rx_key.into(), &clt_rx_iv.into());
        clt_rx.apply_keystream(&mut wire_down);
        assert_eq!(&wire_down, plaintext_down);
    }

    #[test]
    fn msg_splitter_abridged_and_intermediate() {
        // Abridged: short packet (len_words = 2 -> 1 + 8 bytes) + long packet (0x7F + 3-byte len=130 words -> 4 + 520 bytes)
        let mut ab = MsgSplitter::new(PROTO_TAG_ABRIDGED);
        let mut pkt1 = vec![2u8];
        pkt1.extend_from_slice(&[0x11; 8]);
        let mut pkt2 = vec![0x7Fu8, 130, 0, 0];
        pkt2.extend_from_slice(&[0x22; 520]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&pkt1);
        stream.extend_from_slice(&pkt2);

        // Feed in awkward chunks
        let out1 = ab.push(&stream[..5]).unwrap();
        assert!(out1.is_empty());
        let out2 = ab.push(&stream[5..20]).unwrap();
        assert_eq!(out2.len(), 1);
        assert_eq!(out2[0], pkt1);
        let out3 = ab.push(&stream[20..]).unwrap();
        assert_eq!(out3.len(), 1);
        assert_eq!(out3[0], pkt2);

        // Intermediate / Padded Intermediate: 4-byte LE length header
        let mut inter = MsgSplitter::new(PROTO_TAG_SECURE);
        let mut ipkt1 = (12u32).to_le_bytes().to_vec();
        ipkt1.extend_from_slice(&[0xAA; 12]);
        let mut ipkt2 = (4u32 | 0x8000_0000).to_le_bytes().to_vec(); // quick-ack bit set
        ipkt2.extend_from_slice(&[0xBB; 4]);

        let mut istream = Vec::new();
        istream.extend_from_slice(&ipkt1);
        istream.extend_from_slice(&ipkt2);
        let outs = inter.push(&istream).unwrap();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0], ipkt1);
        assert_eq!(outs[1], ipkt2);
    }

    #[tokio::test]
    async fn ws_frame_codec_masking_and_fragmentation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Send a Ping frame, then a 2-part fragmented binary message, then Close
            let ping = encode_ws_frame(0x09, b"hi", false);
            sock.write_all(&ping).await.unwrap();

            // Read Pong reply from client (masked)
            let mut pong_hdr = [0u8; 8];
            sock.read_exact(&mut pong_hdr).await.unwrap();
            assert_eq!(pong_hdr[0], 0x8A); // FIN + Pong
            assert_eq!(pong_hdr[1] & 0x80, 0x80); // Masked
            assert_eq!(pong_hdr[1] & 0x7F, 2);

            // Fragment 1: FIN=0, opcode=0x02, payload "hello-"
            let mut f1 = vec![0x02, 6];
            f1.extend_from_slice(b"hello-");
            // Fragment 2: FIN=1, opcode=0x00, payload "world"
            let mut f2 = vec![0x80, 5];
            f2.extend_from_slice(b"world");
            sock.write_all(&f1).await.unwrap();
            sock.write_all(&f2).await.unwrap();

            let close = encode_ws_frame(0x08, &[], false);
            sock.write_all(&close).await.unwrap();
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (rh, wh) = tokio::io::split(WsTransport::Plain(stream));
        let mut reader = WsReader {
            inner: rh,
            buf: Vec::new(),
        };
        let writer = Arc::new(AsyncMutex::new(WsWriter { inner: wh }));

        let msg = reader.recv_message(&writer).await.unwrap().expect("message");
        assert_eq!(msg, b"hello-world");

        let eof = reader.recv_message(&writer).await.unwrap();
        assert!(eof.is_none());
        server.await.unwrap();
    }

    #[test]
    fn cf_domain_decoder_and_routing_helpers() {
        let domains = default_cf_domains();
        assert_eq!(domains.len(), CFPROXY_ENC.len());
        for d in &domains {
            assert!(d.ends_with(".co.uk"), "expected .co.uk suffix: {d}");
            assert!(d.len() > 7);
        }
        assert_eq!(
            ws_domains(2, false),
            vec!["kws2.web.telegram.org".to_string()]
        );
        assert_eq!(
            ws_domains(203, true),
            vec![
                "kws2-1.web.telegram.org".to_string(),
                "kws2.web.telegram.org".to_string(),
            ]
        );
        assert_eq!(dc_ws_redirect_ip(2), Some("149.154.167.220"));
        assert_eq!(dc_ws_redirect_ip(4), Some("149.154.167.220"));
        assert_eq!(dc_default_tcp_ip(5), Some("149.154.171.5"));

        let (tg, tme) = build_proxy_links("0.0.0.0", 1443, &"a".repeat(32));
        assert!(tg.starts_with("tg://proxy?server=127.0.0.1&port=1443&secret=ddaaaa"));
        assert!(tme.starts_with("https://t.me/proxy?server=127.0.0.1&port=1443&secret=ddaaaa"));
    }

    #[test]
    fn ios_phone_link_uses_lan_and_preserves_dd_in_raw_secret() {
        for address in ["172.29.209.1", "127.0.0.1", "0.0.0.0", "203.0.113.1"] {
            assert!(!phone_address(address.parse().unwrap()));
        }
        assert!(phone_address("192.168.1.8".parse().unwrap()));
        let secret = format!("dd{}", "1".repeat(30));
        let (_, url) = build_proxy_links("192.168.1.8", 1443, &secret);
        assert_eq!(url, format!("https://t.me/proxy?server=192.168.1.8&port=1443&secret=dd{secret}"));
    }

    #[tokio::test]
    async fn local_proxy_start_stop_and_loopback_status() {
        // Reserve an ephemeral free port, drop listener, then bind TgProxyRuntime on it
        let probe_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe_l.local_addr().unwrap().port();
        drop(probe_l);

        let rt = TgProxyRuntime::new();
        let settings = TgProxySettings {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port,
            secret: generate_secret_hex(),
            fallback_cfproxy: true,
            custom_cf_domains: Vec::new(),
        };

        let bound = rt.start(&settings).await.expect("start local proxy");
        assert_eq!(bound.port(), port);
        assert!(rt.is_running());
        assert!(probe_local_listener("127.0.0.1", port).await);

        let st = rt.status(&settings);
        assert!(st.running);
        assert_eq!(st.port, port);
        assert!(st.tg_link.contains(&format!("port={port}")));

        rt.stop().await;
        assert!(!rt.is_running());
        assert!(rt.bound_addr().await.is_none());
    }
}
