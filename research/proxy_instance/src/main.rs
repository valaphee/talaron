use std::net::SocketAddr;
use std::os::fd::{FromRawFd as _, OwnedFd};

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut as _, KeyInit as _};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use anstyle::{AnsiColor, Color, Style};
use tokio::net::UdpSocket;

mod client;
mod jam;
mod server;

type Cipher = AesGcm<Aes256, U12, U12>;

const FIELD: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightMagenta)));
const C2S: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightGreen)));
const S2C: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightRed)));

const SYN: u8 = 1 << 0;
const ACK: u8 = 1 << 1;
const FIN: u8 = 1 << 2;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();

    let server_addr: SocketAddr = args[0].parse().unwrap();

    let c2s_key: [u8; 32] = key(&args[1]);
    let c2s_salt = args[2].parse::<u64>().unwrap().to_le_bytes();
    let s2c_key: [u8; 32] = key(&args[3]);
    let s2c_salt = args[4].parse::<u64>().unwrap().to_le_bytes();

    let client = std::net::UdpSocket::from(unsafe { OwnedFd::from_raw_fd(0) });
    client.set_nonblocking(true).unwrap();
    let client = UdpSocket::from_std(client).unwrap();

    let server = UdpSocket::bind("0.0.0.0:0").await.unwrap();

    let protocols = jam::schema::parse(&std::fs::read_to_string("research/jam.xml").unwrap());

    let channels = [
        "ClientInInstance",
        "ClientOutInstance",
        "ClientInCombat",
        "ClientInVoice",
        "ClientInStats",
        "ClientOutCheats",
        "0xCEED7F6A",
        "0x537588A1",
        "ClientOutPvP",
        "ClientOutStats",
        "ClientOutSpectate",
    ]
    .map(|name| {
        protocols
            .iter()
            .find(|protocol| protocol.name == name)
            .unwrap()
    });

    let c2s_cipher = Cipher::new((&c2s_key).into());
    let s2c_cipher = Cipher::new((&s2c_key).into());

    let mut client_addr = None;
    let mut client_buf = vec![0u8; 65_535];
    let mut server_buf = vec![0u8; 65_535];

    loop {
        let (packet, buf, from_server) = tokio::select! {
            packet = client.recv_from(&mut client_buf) => (packet, &client_buf, false),
            packet = server.recv_from(&mut server_buf) => (packet, &server_buf, true),
        };

        let (len, addr) = packet.unwrap();
        let buf = &buf[..len];

        if !from_server && *client_addr.get_or_insert(addr) != addr {
            continue;
        }

        let (cipher, salt) = if from_server {
            (&s2c_cipher, &s2c_salt)
        } else {
            (&c2s_cipher, &c2s_salt)
        };

        let (header, payload) = buf[16..].split_at(34);
        let mut payload = payload.to_vec();

        let conn = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let seq = u32::from_le_bytes(header[16..20].try_into().unwrap());

        cipher
            .decrypt_inout_detached(
                &nonce(salt, seq),
                &header[12..],
                (&mut *payload).into(),
                header[..12].try_into().unwrap(),
            )
            .unwrap();

        if conn & 0xF == 1 {
            if from_server {
                let packet = server::read(&payload[..], &channels);
                if false {
                    println!("{:?}", packet);
                }
            } else {
                let packet = client::read(&payload[..], &channels);
                if false {
                    println!("{:?}", packet);
                }
            }
        }

        if from_server {
            if let Some(addr) = client_addr {
                client.send_to(buf, addr).await.unwrap();
            }
        } else {
            server.send_to(buf, server_addr).await.unwrap();
        }

        if header[32] & FIN != 0 {
            break;
        }
    }
}

fn nonce(salt: &[u8; 8], seq: u32) -> Nonce<U12> {
    let mut nonce = Nonce::<U12>::default();
    nonce[..8].copy_from_slice(salt);
    nonce[8..].copy_from_slice(&seq.to_le_bytes());
    nonce
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn key<const N: usize>(value: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).unwrap())
}
