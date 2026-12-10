use std::collections::HashMap;
use std::fs::File;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Instant;

use anstyle::{AnsiColor, Color, Style};
use futures_util::{SinkExt as _, StreamExt as _};
use prost_reflect::{DescriptorPool, DynamicMessage};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, rustls};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::{accept_hdr_async, client_async_tls};

const PROTOCOL: &str = "v1.rpc.battle.net";

const C2S: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightGreen)));
const S2C: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightRed)));

#[tokio::main]
async fn main() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .unwrap();

    let tls_acceptor = TlsAcceptor::from(Arc::new({
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                rustls_pemfile::certs(&mut std::io::BufReader::new(
                    File::open("fullchain.pem").unwrap(),
                ))
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
                rustls_pemfile::private_key(&mut std::io::BufReader::new(
                    File::open("privkey.pem").unwrap(),
                ))
                .unwrap()
                .unwrap(),
            )
            .unwrap();

        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config
    }));

    let pool = DescriptorPool::decode(
        std::fs::read("research/proto/descriptors.pb")
            .unwrap()
            .as_slice(),
    )
    .unwrap();

    let header_type = pool.get_message_by_name("bgs.protocol.Header").unwrap();

    let service_options = pool
        .get_extension_by_name("bgs.protocol.service_options")
        .unwrap();

    let services: HashMap<_, _> = pool
        .services()
        .map(|service| {
            let options = service.options();
            let value = options.get_extension(&service_options);
            let name = value
                .as_message()
                .unwrap()
                .get_field_by_name("descriptor_name")
                .unwrap();

            (fnv1a(name.as_str().unwrap()), service)
        })
        .collect();

    let method_options = pool
        .get_extension_by_name("bgs.protocol.method_options")
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:1119").await.unwrap();
    let (client, _) = listener.accept().await.unwrap();
    drop(listener);

    let start = Instant::now();

    let client = tls_acceptor.accept(client).await.unwrap();

    let mut request = "wss://eu.actual.battle.net:1119/"
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", PROTOCOL.parse().unwrap());

    let server = TcpStream::connect("eu.actual.battle.net:1119")
        .await
        .unwrap();
    let (server, response) = client_async_tls(request, server).await.unwrap();

    assert_eq!(
        response
            .headers()
            .get("Sec-WebSocket-Protocol")
            .and_then(|value| value.to_str().ok()),
        Some(PROTOCOL),
    );

    let client = accept_hdr_async(client, |_: &Request, mut response: Response| {
        response
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", PROTOCOL.parse().unwrap());
        Ok(response)
    })
    .await
    .unwrap();

    let (mut client_tx, mut client_rx) = client.split();
    let (mut server_tx, mut server_rx) = server.split();

    let mut pending = HashMap::new();

    loop {
        let (message, from_server) = tokio::select! {
            message = client_rx.next() => (message, false),
            message = server_rx.next() => (message, true),
        };

        let Some(message) = message else { break };
        let message = message.unwrap();

        if let Message::Binary(bytes) = &message {
            let (length, bytes) = bytes.split_first_chunk::<2>().unwrap();
            let (header, payload) = bytes.split_at(u16::from_be_bytes(*length).into());

            let header = DynamicMessage::decode(header_type.clone(), header).unwrap();

            let token = header.get_field_by_name("token").unwrap().as_u32().unwrap();

            let response = header
                .get_field_by_name("service_id")
                .unwrap()
                .as_u32()
                .unwrap()
                == 0xFE;

            let method = if response {
                pending.remove(&(!from_server, token))
            } else {
                let service_hash = header
                    .get_field_by_name("service_hash")
                    .unwrap()
                    .as_u32()
                    .unwrap();

                let method_id = header
                    .get_field_by_name("method_id")
                    .unwrap()
                    .as_u32()
                    .unwrap();

                services.get(&service_hash).and_then(|service| {
                    service.methods().find(|method| {
                        method
                            .options()
                            .get_extension(&method_options)
                            .as_message()
                            .unwrap()
                            .get_field_by_name("id")
                            .unwrap()
                            .as_u32()
                            .unwrap()
                            == method_id
                    })
                })
            };

            if let Some(method) = method {
                if !response {
                    pending.insert((from_server, token), method.clone());
                }

                let message = DynamicMessage::decode(
                    if response {
                        method.output()
                    } else {
                        method.input()
                    },
                    payload,
                )
                .unwrap();

                if false {
                    println!(
                        "[{:9.3}] {} {} {}",
                        start.elapsed().as_secs_f64(),
                        if from_server {
                            format!("{S2C}S → C{S2C:#}")
                        } else {
                            format!("{C2S}C → S{C2S:#}")
                        },
                        method.full_name(),
                        message.to_text_format(),
                    );
                }

                if response
                    && method.full_name()
                        == "bgs.protocol.game_utilities.v2.client.GameUtilitiesService.ProcessTask"
                {
                    let result = message.get_field_by_name("result").unwrap();

                    let mut keys: [Option<[u8; 64]>; 4] = [None; 4];
                    let mut cid = None;
                    let mut host: Option<SocketAddr> = None;

                    for field in result.as_list().unwrap() {
                        let field = field.as_message().unwrap();
                        let value = field.get_field_by_name("value").unwrap();
                        let value = value.as_message().unwrap();

                        match field.get_field_by_name("name").unwrap().as_str().unwrap() {
                            name @ ("k0" | "k1" | "k2" | "k3") => {
                                keys[usize::from(name.as_bytes()[1] - b'0')] = Some(
                                    value
                                        .get_field_by_name("blob_value")
                                        .unwrap()
                                        .as_bytes()
                                        .unwrap()
                                        .as_ref()
                                        .try_into()
                                        .unwrap(),
                                );
                            }
                            "cid" => {
                                cid = Some(
                                    value
                                        .get_field_by_name("uint_value")
                                        .unwrap()
                                        .as_u64()
                                        .unwrap(),
                                );
                            }
                            "hostv4" => {
                                host = Some(
                                    value
                                        .get_field_by_name("string_value")
                                        .unwrap()
                                        .as_str()
                                        .unwrap()
                                        .parse()
                                        .unwrap(),
                                );
                            }
                            _ => {}
                        }
                    }

                    let host = host.unwrap().to_owned();
                    let cid = cid.unwrap().to_string();
                    let [k0, k1, k2, k3] = keys.map(Option::unwrap);

                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    redirect("-I", host, addr.port());
                    tokio::spawn(async move {
                        let (socket, _) = listener.accept().await.unwrap();
                        redirect("-D", host, addr.port());

                        tokio::process::Command::new(
                            std::env::current_exe()
                                .unwrap()
                                .with_file_name("proxy_lobby"),
                        )
                        .args([
                            host.to_string(),
                            cid,
                            hex(&k0),
                            hex(&k1),
                            hex(&k2),
                            hex(&k3),
                        ])
                        .stdin(OwnedFd::from(socket.into_std().unwrap()))
                        .spawn()
                        .unwrap();
                    });
                }
            }
        }

        if matches!(&message, Message::Ping(_) | Message::Pong(_)) {
            continue;
        }

        let closing = message.is_close();

        if from_server {
            client_tx.send(message).await.unwrap();
        } else {
            server_tx.send(message).await.unwrap();
        }

        if closing {
            break;
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn fnv1a(name: &str) -> u32 {
    name.bytes().fold(0x811C9DC5u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x01000193)
    })
}

fn redirect(action: &str, server: SocketAddr, port: u16) {
    assert!(
        std::process::Command::new("iptables")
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
