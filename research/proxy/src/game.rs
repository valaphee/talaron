use std::net::SocketAddr;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use tokio::net::UdpSocket;

type Cipher = AesGcm<Aes256, U12, U12>;

pub async fn proxy(
    server_addr: SocketAddr,
    c2s_key: &[u8; 32],
    c2s_salt: [u8; 8],
    s2c_key: &[u8; 32],
    s2c_salt: [u8; 8],
) -> SocketAddr {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client.local_addr().unwrap();

    let server = UdpSocket::bind("0.0.0.0:0").await.unwrap();

    let c2s_cipher = Cipher::new(c2s_key.into());
    let s2c_cipher = Cipher::new(s2c_key.into());

    tokio::spawn(async move {
        let mut client_addr = None;
        let mut buf = vec![0u8; 65_535];

        loop {
            let from_server = tokio::select! {
                ready = client.readable() => {
                    ready.unwrap();
                    false
                }
                ready = server.readable() => {
                    ready.unwrap();
                    true
                }
            };

            let (len, addr) =
                match if from_server { &server } else { &client }.try_recv_from(&mut buf) {
                    Ok(packet) => packet,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        continue;
                    }
                    Err(err) => panic!("UDP receive failed: {err}"),
                };

            if !from_server {
                client_addr = Some(addr)
            }

            let (cipher, salt) = if from_server {
                (&s2c_cipher, &s2c_salt)
            } else {
                (&c2s_cipher, &c2s_salt)
            };

            {
                let (header, payload) = buf[16..len].split_at_mut(34);

                let conn = u32::from_le_bytes(header[12..16].try_into().unwrap());
                let seq = u32::from_le_bytes(header[16..20].try_into().unwrap());
                let ack = u32::from_le_bytes(header[20..24].try_into().unwrap());
                let ack_bits = u64::from_le_bytes(header[24..32].try_into().unwrap());
                let flags = header[32];

                cipher
                    .decrypt_inout_detached(
                        &nonce(salt, seq),
                        &header[12..],
                        (&mut *payload).into(),
                        header[..12].try_into().unwrap(),
                    )
                    .unwrap();

                header[33] = 0xAD;

                let tag = cipher
                    .encrypt_inout_detached(
                        &nonce(salt, seq),
                        &header[12..],
                        (&mut *payload).into(),
                    )
                    .unwrap();

                header[..12].copy_from_slice(&tag);
            }

            if from_server {
                if let Some(addr) = client_addr {
                    client.send_to(&buf[..len], addr).await.unwrap();
                }
            } else {
                server.send_to(&buf[..len], server_addr).await.unwrap();
            }
        }
    });

    client_addr
}

fn nonce(salt: &[u8; 8], seq: u32) -> Nonce<U12> {
    let mut nonce = Nonce::<U12>::default();
    nonce[..8].copy_from_slice(salt);
    nonce[8..].copy_from_slice(&seq.to_le_bytes());
    nonce
}
