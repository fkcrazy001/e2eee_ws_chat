use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, Result, anyhow};
use axum::{
    Router,
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::IntoResponse,
    routing::get,
};
use futures::{sink::SinkExt, stream::StreamExt};
use lru::LruCache;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, mpsc};
use tower_http::{services::ServeDir, trace::TraceLayer};
use tracing::{info, warn};

#[derive(Clone)]
struct AppState {
    rooms: Arc<Mutex<HashMap<String, Room>>>,
}

struct Room {
    seq: u64,
    host_id: Option<String>,
    peers: HashMap<String, Peer>,
    history: VecDeque<StoredMsg>,
    // msg_id 去重（简单做 LRU，避免内存无限增长）
    seen_msg_ids: LruCache<String, ()>,
}

#[derive(Clone)]
struct Peer {
    pubkey_b64: String,
    tx: mpsc::UnboundedSender<Message>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerInfo {
    client_id: String,
    pubkey_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredMsg {
    seq: u64,
    from: String,
    msg_id: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientMsg {
    Hello {
        room: String,
        client_id: String,
        pubkey_b64: String,
    },

    // host -> new peer：用 ECDH shared_secret 包起来的 room_key
    KeyOffer {
        room: String,
        to: String,
        from: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },

    // 群聊消息（服务端只看到密文）
    Msg {
        room: String,
        from: String,
        msg_id: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },

    // 离线拉取：拉 seq > since_seq 的密文历史
    Pull {
        room: String,
        since_seq: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerMsg {
    Welcome {
        room: String,
        client_id: String,
    },
    Host {
        client_id: String,
    },
    Peers {
        peers: Vec<PeerInfo>,
    },
    PeerJoin {
        client_id: String,
        pubkey_b64: String,
    },
    PeerLeave {
        client_id: String,
    },
    KeyOffer {
        room: String,
        to: String,
        from: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },
    Msg(StoredMsg),
    History {
        messages: Vec<StoredMsg>,
    },
    Error {
        message: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,tower_http=info".to_string()),
        )
        .init();

    let state = AppState {
        rooms: Arc::new(Mutex::new(HashMap::new())),
    };

    // 不依赖运行时 cwd：从 server crate 位置推导 web 目录
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("web");

    let app = Router::new()
        .route("/ws", get(ws_handler))
        .fallback_service(ServeDir::new(web_dir))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();
    info!("打开 http://{} 进行测试", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(state, socket))
}

async fn handle_socket(state: AppState, socket: WebSocket) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let send_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    // 1) 首包必须是 HELLO
    let hello = match ws_rx.next().await {
        Some(Ok(Message::Text(s))) => match serde_json::from_str::<ClientMsg>(&s) {
            Ok(ClientMsg::Hello {
                room,
                client_id,
                pubkey_b64,
            }) => (room, client_id, pubkey_b64),
            _ => {
                let _ = out_tx.send(Message::Close(None));
                return;
            }
        },
        _ => return,
    };

    let (room_id, client_id, pubkey_b64) = hello;
    info!(%room_id, %client_id, "client connected");

    // 2) 注册进房间
    let (host_id, peers_snapshot) = {
        let mut rooms = state.rooms.lock().await;
        let room = rooms.entry(room_id.clone()).or_insert_with(|| Room {
            seq: 0,
            host_id: None,
            peers: HashMap::new(),
            history: VecDeque::new(),
            seen_msg_ids: LruCache::new(2048.try_into().unwrap()),
        });

        room.peers.insert(
            client_id.clone(),
            Peer {
                pubkey_b64: pubkey_b64.clone(),
                tx: out_tx.clone(),
            },
        );

        if room.host_id.is_none() {
            room.host_id = Some(client_id.clone());
        }

        let host_id = room.host_id.clone().unwrap();
        let peers_snapshot = room
            .peers
            .iter()
            .filter(|(id, _)| *id != &client_id)
            .map(|(id, p)| PeerInfo {
                client_id: id.clone(),
                pubkey_b64: p.pubkey_b64.clone(),
            })
            .collect::<Vec<_>>();

        (host_id, peers_snapshot)
    };

    // 3) 给自己发 welcome / peers / host
    let _ = send_server_msg(
        &out_tx,
        &ServerMsg::Welcome {
            room: room_id.clone(),
            client_id: client_id.clone(),
        },
    );
    let _ = send_server_msg(
        &out_tx,
        &ServerMsg::Peers {
            peers: peers_snapshot,
        },
    );
    let _ = send_server_msg(&out_tx, &ServerMsg::Host { client_id: host_id });

    // 4) 广播 peer_join
    broadcast_to_room(
        &state,
        &room_id,
        Some(&client_id),
        &ServerMsg::PeerJoin {
            client_id: client_id.clone(),
            pubkey_b64: pubkey_b64.clone(),
        },
    )
    .await;

    // 5) 主循环：处理客户端消息
    while let Some(msg) = ws_rx.next().await {
        let msg = match msg {
            Ok(m) => m,
            Err(_) => break,
        };

        let txt = match msg {
            Message::Text(s) => s,
            Message::Close(_) => break,
            _ => continue,
        };

        let parsed: ClientMsg = match serde_json::from_str(&txt) {
            Ok(v) => v,
            Err(e) => {
                warn!(%room_id, %client_id, "bad json: {e}");
                let _ = send_server_msg(
                    &out_tx,
                    &ServerMsg::Error {
                        message: "bad json".to_string(),
                    },
                );
                continue;
            }
        };

        if let Err(e) = handle_client_msg(&state, &room_id, &client_id, parsed).await {
            warn!(%room_id, %client_id, "handle msg error: {e:#}");
            let _ = send_server_msg(
                &out_tx,
                &ServerMsg::Error {
                    message: format!("{e:#}"),
                },
            );
        }
    }

    // 6) 断开：从 room 移除
    disconnect(&state, &room_id, &client_id).await;
    send_task.abort();
    info!(%room_id, %client_id, "client disconnected");
}

async fn handle_client_msg(
    state: &AppState,
    room_id: &str,
    client_id: &str,
    msg: ClientMsg,
) -> Result<()> {
    match msg {
        ClientMsg::Hello { .. } => Err(anyhow!("重复 hello"))?,

        ClientMsg::KeyOffer {
            room,
            to,
            from,
            nonce_b64,
            ciphertext_b64,
        } => {
            ensure_same_room(room_id, &room)?;
            // 只做转发：服务端不解析内容
            let target_tx = {
                let rooms = state.rooms.lock().await;
                let room = rooms.get(room_id).context("room not found")?;
                room.peers.get(&to).map(|p| p.tx.clone())
            };
            if let Some(tx) = target_tx {
                let _ = send_server_msg(
                    &tx,
                    &ServerMsg::KeyOffer {
                        room,
                        to,
                        from,
                        nonce_b64,
                        ciphertext_b64,
                    },
                );
            }
            Ok(())
        }

        ClientMsg::Msg {
            room,
            from,
            msg_id,
            nonce_b64,
            ciphertext_b64,
        } => {
            ensure_same_room(room_id, &room)?;
            if from != client_id {
                Err(anyhow!("from != client_id"))?;
            }

            let stored = {
                let mut rooms = state.rooms.lock().await;
                let room = rooms.get_mut(room_id).context("room not found")?;
                if room.seen_msg_ids.contains(&msg_id) {
                    // 去重：直接丢弃
                    return Ok(());
                }
                room.seen_msg_ids.put(msg_id.clone(), ());

                room.seq += 1;
                let stored = StoredMsg {
                    seq: room.seq,
                    from,
                    msg_id,
                    nonce_b64,
                    ciphertext_b64,
                };

                // 缓存历史（密文）
                room.history.push_back(stored.clone());
                while room.history.len() > 2000 {
                    room.history.pop_front();
                }
                stored
            };

            broadcast_to_room(state, room_id, None, &ServerMsg::Msg(stored)).await;
            Ok(())
        }

        ClientMsg::Pull { room, since_seq } => {
            ensure_same_room(room_id, &room)?;
            let messages = {
                let rooms = state.rooms.lock().await;
                let room = rooms.get(room_id).context("room not found")?;
                room.history
                    .iter()
                    .filter(|m| m.seq > since_seq)
                    .cloned()
                    .collect::<Vec<_>>()
            };

            let tx = {
                let rooms = state.rooms.lock().await;
                let room = rooms.get(room_id).context("room not found")?;
                room.peers.get(client_id).map(|p| p.tx.clone())
            };
            if let Some(tx) = tx {
                let _ = send_server_msg(&tx, &ServerMsg::History { messages });
            }
            Ok(())
        }
    }
}

async fn disconnect(state: &AppState, room_id: &str, client_id: &str) {
    let mut new_host: Option<String> = None;
    let mut need_broadcast_host = false;

    {
        let mut rooms = state.rooms.lock().await;
        if let Some(room) = rooms.get_mut(room_id) {
            room.peers.remove(client_id);

            // host 离线就换一个（最简单：取迭代器第一个）
            if room.host_id.as_deref() == Some(client_id) {
                room.host_id = room.peers.keys().next().cloned();
                new_host = room.host_id.clone();
                need_broadcast_host = true;
            }

            if room.peers.is_empty() {
                rooms.remove(room_id);
                return;
            }
        }
    }

    broadcast_to_room(
        state,
        room_id,
        Some(client_id),
        &ServerMsg::PeerLeave {
            client_id: client_id.to_string(),
        },
    )
    .await;

    if need_broadcast_host && let Some(host) = new_host {
        broadcast_to_room(state, room_id, None, &ServerMsg::Host { client_id: host }).await;
    }
}

async fn broadcast_to_room(state: &AppState, room_id: &str, except: Option<&str>, msg: &ServerMsg) {
    let peers = {
        let rooms = state.rooms.lock().await;
        let Some(room) = rooms.get(room_id) else {
            return;
        };
        room.peers
            .iter()
            .filter(|(id, _)| except.map(|e| e != id.as_str()).unwrap_or(true))
            .map(|(_, p)| p.tx.clone())
            .collect::<Vec<_>>()
    };

    for tx in peers {
        let _ = send_server_msg(&tx, msg);
    }
}

fn send_server_msg(tx: &mpsc::UnboundedSender<Message>, msg: &ServerMsg) -> Result<()> {
    let s = serde_json::to_string(msg)?;
    tx.send(Message::Text(s))
        .map_err(|_| anyhow!("send failed"))
}

fn ensure_same_room(current: &str, got: &str) -> Result<()> {
    if current != got {
        Err(anyhow!("room mismatch"))?;
    }
    Ok(())
}
