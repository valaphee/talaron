use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::OwnedFd;
use std::process::Command;
use std::time::Instant;

use anstyle::{AnsiColor, Color, Style};
use bytes::{Buf as _, BufMut as _, BytesMut};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use panama::Panama;
use panama::cipher::{KeyIvInit, StreamCipher};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::codec::{Codec, Framed};
use crate::jam::Value;

mod codec;
mod jam;

const FIELD: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightMagenta)));
const C2S: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightGreen)));
const S2C: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightRed)));

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();

    let server_addr: SocketAddr = args[0].parse().unwrap();
    let cid: u64 = args[1].parse().unwrap();
    let keys: [[u8; 64]; 4] = std::array::from_fn(|i| key(&args[i + 2]));

    let protocols = jam::schema::parse(&fs::read_to_string("research/jam.xml").unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

    let addr = listener.local_addr().unwrap();
    redirect("-I", server_addr, addr.port());

    let (mut client, _) = listener.accept().await.unwrap();

    redirect("-D", server_addr, addr.port());

    drop(listener);

    let start = Instant::now();

    let mut server = TcpStream::connect(server_addr).await.unwrap();

    let client_hello = forward::<17>(&mut client, &mut server).await;
    assert_eq!(&client_hello, b"HELLO PRO CLIENT\0");

    let server_hello = forward::<17>(&mut server, &mut client).await;
    assert_eq!(&server_hello, b"HELLO PRO SERVER\0");

    let client_challenge = forward::<40>(&mut client, &mut server).await;
    assert_eq!(
        u64::from_le_bytes(client_challenge[..8].try_into().unwrap()),
        cid,
    );
    let cn = &client_challenge[8..];

    let server_challenge = forward::<65>(&mut server, &mut client).await;
    let sn = &server_challenge[33..];

    let client_response = forward::<40>(&mut client, &mut server).await;

    assert_eq!(
        u64::from_le_bytes(client_response[..8].try_into().unwrap()),
        pow(&server_challenge[..32], u32::from(server_challenge[32])),
    );
    assert_eq!(
        &client_response[8..],
        hmac_sha256(&keys[0], &[cn, sn]).as_slice(),
    );

    let server_response = forward::<32>(&mut server, &mut client).await;

    assert_eq!(
        &server_response,
        hmac_sha256(&keys[1], &[sn, cn]).as_slice(),
    );

    let s2c_key = hmac_sha256(&keys[2], &[cn, sn]);
    let c2s_key = hmac_sha256(&keys[3], &[sn, cn]);

    let mut s2c_encryptor = Panama::new_from_slices(&s2c_key, &s2c_key).unwrap();
    let mut s2c_decryptor = Panama::new_from_slices(&s2c_key, &s2c_key).unwrap();

    let c2s_encryptor = Panama::new_from_slices(&c2s_key, &c2s_key).unwrap();
    let c2s_decryptor = Panama::new_from_slices(&c2s_key, &c2s_key).unwrap();

    let mut bytes = [0; 467];
    server.read_exact(&mut bytes).await.unwrap();
    s2c_decryptor.apply_keystream(&mut bytes);
    s2c_encryptor.apply_keystream(&mut bytes);
    client.write_all(&bytes).await.unwrap();

    let (mut client_tx, mut client_rx) = Framed::new(
        client,
        Codec {
            encryptor: s2c_encryptor,
            decryptor: c2s_decryptor,
            decrypted: 0,
        },
    )
    .split();

    let (mut server_tx, mut server_rx) = Framed::new(
        server,
        Codec {
            encryptor: c2s_encryptor,
            decryptor: s2c_decryptor,
            decrypted: 0,
        },
    )
    .split();

    let mut channels = vec![protocols.first().unwrap()];

    loop {
        let (packet, from_server) = tokio::select! {
            packet = client_rx.next() => (packet, false),
            packet = server_rx.next() => (packet, true),
        };

        let Some(packet) = packet else { break };
        let mut bytes = packet.unwrap();
        let mut buf = bytes.as_ref();

        let channel = buf.get_u8();
        let message_type = buf.get_u8();

        let protocol = channels[channel as usize];
        let message_type = &protocol.messages[message_type as usize];

        if let Ok(mut message) = jam::read(message_type, &mut buf) {
            if false {
                println!(
                    "[{:9.3}] {} {} {} {:?}",
                    start.elapsed().as_secs_f64(),
                    if from_server {
                        format!("{S2C}S → C{S2C:#}")
                    } else {
                        format!("{C2S}C → S{C2S:#}")
                    },
                    protocol.name,
                    message_type.name,
                    message,
                );
            }

            match message_type.id {
                1 => {
                    channels.extend(message["0"].as_slice().iter().map(|value| {
                        protocols
                            .iter()
                            .find(|protocol| protocol.crc == value.as_u32())
                            .unwrap()
                    }));
                }
                20600 => {
                    {
                        let mut bytes = Vec::new();
                        jam::write(&message, &mut bytes).unwrap();

                        let mut state = 0xED7C_37EA_8F5D_39F0u64;

                        for chunk in bytes[1..].chunks_mut(8) {
                            for _ in 0..10 {
                                state = (state ^ 0xCBF2_9CE4_8422_2325)
                                    .wrapping_mul(0x0000_0100_0000_01B3);
                            }

                            for (byte, mask) in chunk.iter_mut().zip(state.to_le_bytes()) {
                                *byte ^= mask;
                            }
                        }

                        message = jam::read(message_type, &mut bytes.as_slice()).unwrap();

                        *message["0"].as_bool_mut() = false;
                    }

                    let value = &mut message["1"];

                    let c2s_seed = value["2"].as_u64();
                    let s2c_seed = value["3"].as_u64();

                    for value in value["5"].as_slice_mut() {
                        *value["0"].as_u16_mut() = 0;

                        for value in value["1"].as_slice_mut() {
                            *value.as_u8_mut() = 0;
                        }

                        for value in value["2"].as_slice_mut() {
                            *value.as_u8_mut() = 0;
                        }
                    }

                    let port = value["6"].as_u16();

                    let host = String::from_utf8(
                        value["7"]
                            .as_slice()
                            .iter()
                            .map(Value::as_u8)
                            .take_while(|&byte| byte != 0)
                            .collect(),
                    )
                    .unwrap();

                    let c2s_key: [u8; 32] =
                        std::array::from_fn(|i| value["9"].as_slice()[i].as_u8());

                    let s2c_key: [u8; 32] =
                        std::array::from_fn(|i| value["10"].as_slice()[i].as_u8());

                    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                    let addr = socket.local_addr().unwrap();

                    tokio::process::Command::new(
                        std::env::current_exe()
                            .unwrap()
                            .with_file_name("proxy_instance"),
                    )
                    .args([
                        SocketAddr::new(host.parse().unwrap(), port).to_string(),
                        hex(&c2s_key),
                        c2s_seed.to_string(),
                        hex(&s2c_key),
                        s2c_seed.to_string(),
                    ])
                    .stdin(OwnedFd::from(socket))
                    .spawn()
                    .unwrap();

                    *value["6"].as_u16_mut() = addr.port();

                    let host = addr.ip().to_string();

                    for (i, value) in value["7"].as_slice_mut().iter_mut().enumerate() {
                        *value.as_u8_mut() = host.as_bytes().get(i).copied().unwrap_or(0);
                    }

                    let mut payload = BytesMut::new();
                    payload.put_u8(channel);
                    payload.put_u8(0);

                    jam::write(&message, &mut (&mut payload).writer()).unwrap();

                    bytes = payload.freeze();
                }
                _ => {}
            }
        }

        if from_server {
            client_tx.send(bytes).await.unwrap();
        } else {
            server_tx.send(bytes).await.unwrap();
        }
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    parts.iter().for_each(|part| mac.update(part));
    mac.finalize().into_bytes().into()
}

fn pow(challenge: &[u8], difficulty: u32) -> u64 {
    let bytes = (difficulty / 8) as usize;
    let bits = difficulty % 8;
    let mask = ((1u16 << bits) - 1) as u8;

    let mut prefix = Sha1::new();
    prefix.update(challenge);

    for counter in 1..=u64::MAX {
        let mut hasher = prefix.clone();
        hasher.update(counter.to_le_bytes());

        let digest = hasher.finalize();

        if digest[..bytes].iter().all(|&b| b == 0) && (bits == 0 || digest[bytes] & mask == 0) {
            return counter;
        }
    }

    unreachable!()
}

fn redirect(action: &str, server: SocketAddr, port: u16) {
    assert!(
        Command::new("iptables")
            .args([
                "-t",
                "nat",
                action,
                "OUTPUT",
                "-p",
                "tcp",
                "-d",
                &server.ip().to_string(),
                "--dport",
                &server.port().to_string(),
                "-j",
                "REDIRECT",
                "--to-ports",
                &port.to_string(),
            ])
            .status()
            .unwrap()
            .success()
    );
}

async fn forward<const N: usize>(src: &mut TcpStream, dst: &mut TcpStream) -> [u8; N] {
    let mut bytes = [0; N];

    src.read_exact(&mut bytes).await.unwrap();
    dst.write_all(&bytes).await.unwrap();

    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn key<const N: usize>(value: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).unwrap())
}
