import init, {
  gen_keypair,
  ecdh,
  hkdf_derive_32,
  random_nonce,
  random_bytes,
  aead_encrypt,
  aead_decrypt,
} from "./pkg/crypto_wasm.js";

const $ = (id) => document.getElementById(id);

const textEnc = new TextEncoder();
const textDec = new TextDecoder();

function log(line) {
  const el = $("log");
  el.textContent += line + "\n";
  el.scrollTop = el.scrollHeight;
}

function b64FromBytes(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s);
}

function bytesFromB64(b64) {
  const bin = atob(b64);
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8;
}

function randId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

let wasmReady = false;
let ws = null;

let roomId = "demo";
let clientId = randId().slice(0, 8);
let hostId = null;

// X25519 keypair
let sk = null; // Uint8Array(32)
let pk = null; // Uint8Array(32)

// peer pubkeys: client_id -> Uint8Array(32)
const peerPubkeys = new Map();

// 群组对称密钥（32 bytes）
let roomKey = null; // Uint8Array(32)

let lastSeq = 0;

function setUI() {
  $("clientId").textContent = clientId;
  $("hostId").textContent = hostId ?? "-";
  $("roomKeyState").textContent = roomKey ? "已就绪" : "未就绪";
  $("lastSeq").textContent = String(lastSeq);
}

function defaultWsUrl() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  return `${proto}://${location.host}/ws`;
}

function resolveWsUrl() {
  const qs = new URLSearchParams(location.search);
  const wsParam = (qs.get("ws") || "").trim();
  if (!wsParam) return defaultWsUrl();

  // 支持：?ws=wss://example.com/ws
  if (wsParam.startsWith("ws://") || wsParam.startsWith("wss://")) return wsParam;

  // 支持：?ws=/ws 或 ?ws=ws
  if (wsParam.startsWith("/")) {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    return `${proto}://${location.host}${wsParam}`;
  }

  // 兜底：当成路径拼到当前站点
  const proto = location.protocol === "https:" ? "wss" : "ws";
  return `${proto}://${location.host}/${wsParam}`;
}

function isHost() {
  return hostId && hostId === clientId;
}

function storeSessionState() {
  const key = `e2ee_demo_${roomId}_${clientId}`;
  sessionStorage.setItem(
    key,
    JSON.stringify({
      // demo：为了离线拉取后可解密，临时把 roomKey 放 sessionStorage（真实产品不要这么干）
      roomKeyB64: roomKey ? b64FromBytes(roomKey) : null,
      lastSeq,
    }),
  );
}

function loadSessionState() {
  const key = `e2ee_demo_${roomId}_${clientId}`;
  const raw = sessionStorage.getItem(key);
  if (!raw) return;
  try {
    const obj = JSON.parse(raw);
    if (obj.roomKeyB64) roomKey = bytesFromB64(obj.roomKeyB64);
    if (typeof obj.lastSeq === "number") lastSeq = obj.lastSeq;
  } catch {}
}

async function ensureWasm() {
  if (wasmReady) return;
  await init();
  wasmReady = true;
  log("[wasm] crypto_wasm 初始化完成");
}

function mustRoomKey() {
  if (!roomKey) {
    log("[warn] room_key 未就绪：等待 host 分发 KEY_OFFER，或你自己成为 host。");
    return false;
  }
  return true;
}

function deriveWrapKey(sharedSecret) {
  const info = textEnc.encode("room-key-wrap-v1");
  const k = hkdf_derive_32(sharedSecret, info);
  return new Uint8Array(k);
}

function sendJson(obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    log("[warn] WebSocket 未连接");
    return;
  }
  ws.send(JSON.stringify(obj));
}

function handleServerMsg(obj) {
  switch (obj.type) {
    case "welcome": {
      log(`[server] welcome room=${obj.room} client_id=${obj.client_id}`);
      break;
    }
    case "host": {
      hostId = obj.client_id;
      setUI();
      log(`[server] host=${hostId}`);
      // 如果自己是 host 且还没有 roomKey，生成一个
      if (isHost() && !roomKey) {
        roomKey = new Uint8Array(random_bytes(32));
        log("[e2ee] 我是 host，已生成 room_key");
        setUI();
        storeSessionState();
      }
      break;
    }
    case "peers": {
      for (const p of obj.peers) {
        peerPubkeys.set(p.client_id, bytesFromB64(p.pubkey_b64));
      }
      log(`[server] peers=${obj.peers.length}`);
      break;
    }
    case "peer_join": {
      peerPubkeys.set(obj.client_id, bytesFromB64(obj.pubkey_b64));
      log(`[server] peer_join ${obj.client_id}`);
      // host 给新 peer 发送 KEY_OFFER
      if (isHost()) {
        if (!roomKey) {
          roomKey = new Uint8Array(random_bytes(32));
          log("[e2ee] 我是 host，已生成 room_key（join 时补生成）");
        }
        log(`[e2ee] 我是 host，向 ${obj.client_id} 分发 room_key（密文）`);
        offerRoomKeyTo(obj.client_id).catch((e) =>
          log(`[err] offer_room_key failed: ${e}`),
        );
        setUI();
        storeSessionState();
      }
      break;
    }
    case "peer_leave": {
      peerPubkeys.delete(obj.client_id);
      log(`[server] peer_leave ${obj.client_id}`);
      break;
    }
    case "key_offer": {
      if (obj.to !== clientId) return;
      log(`[e2ee] 收到 KEY_OFFER from=${obj.from}`);
      acceptRoomKeyFrom(obj.from, obj.nonce_b64, obj.ciphertext_b64).catch((e) =>
        log(`[err] accept_room_key failed: ${e}`),
      );
      break;
    }
    case "msg": {
      onMsg(obj).catch((e) => log(`[err] on_msg failed: ${e}`));
      break;
    }
    case "history": {
      log(`[server] history count=${obj.messages.length}`);
      for (const m of obj.messages) {
        onMsg({ type: "msg", ...m }).catch((e) =>
          log(`[err] on_msg failed: ${e}`),
        );
      }
      break;
    }
    case "error": {
      log(`[server][error] ${obj.message}`);
      break;
    }
    default:
      log(`[server] unknown msg: ${JSON.stringify(obj)}`);
  }
}

async function offerRoomKeyTo(peerId) {
  if (!roomKey) throw new Error("roomKey not set");
  const peerPk = peerPubkeys.get(peerId);
  if (!peerPk) throw new Error("peer pk not found");
  const shared = new Uint8Array(ecdh(sk, peerPk));
  const wrapKey = deriveWrapKey(shared);
  const nonce = new Uint8Array(random_nonce());
  const ct = new Uint8Array(aead_encrypt(wrapKey, nonce, roomKey, new Uint8Array()));

  sendJson({
    type: "key_offer",
    room: roomId,
    to: peerId,
    from: clientId,
    nonce_b64: b64FromBytes(nonce),
    ciphertext_b64: b64FromBytes(ct),
  });
  log(`[e2ee] 已向 ${peerId} 分发 room_key（密文）`);
}

async function acceptRoomKeyFrom(fromPeerId, nonceB64, ctB64) {
  const fromPk = peerPubkeys.get(fromPeerId);
  if (!fromPk) {
    throw new Error("host pubkey not known yet（等一下 peers/peer_join）");
  }
  const shared = new Uint8Array(ecdh(sk, fromPk));
  const wrapKey = deriveWrapKey(shared);
  const nonce = bytesFromB64(nonceB64);
  const ct = bytesFromB64(ctB64);
  const pt = new Uint8Array(aead_decrypt(wrapKey, nonce, ct, new Uint8Array()));
  if (pt.length !== 32) throw new Error("room_key len unexpected");
  roomKey = pt;
  log("[e2ee] room_key 已就绪（服务端无法解密）");
  setUI();
  storeSessionState();
}

async function onMsg(m) {
  // m: {seq, from, msg_id, nonce_b64, ciphertext_b64}
  if (typeof m.seq === "number") {
    if (m.seq > lastSeq) lastSeq = m.seq;
    setUI();
    storeSessionState();
  }

  if (!mustRoomKey()) {
    log(`[msg][seq=${m.seq}] from=${m.from} <无法解密：room_key 未就绪>`);
    return;
  }

  const nonce = bytesFromB64(m.nonce_b64);
  const ct = bytesFromB64(m.ciphertext_b64);
  let pt;
  try {
    pt = new Uint8Array(aead_decrypt(roomKey, nonce, ct, new Uint8Array()));
  } catch {
    log(`[msg][seq=${m.seq}] from=${m.from} <解密失败>`);
    return;
  }
  const text = textDec.decode(pt);
  log(`[msg][seq=${m.seq}] ${m.from}: ${text}`);
}

async function connect() {
  await ensureWasm();

  roomId = $("room").value.trim() || "demo";
  clientId = randId().slice(0, 8);
  hostId = null;
  peerPubkeys.clear();
  roomKey = null;
  lastSeq = 0;
  loadSessionState();

  // 自己的 keypair
  const kp = gen_keypair();
  sk = new Uint8Array(kp.secret_key);
  pk = new Uint8Array(kp.public_key);

  setUI();
  log(`[client] room=${roomId} client_id=${clientId}`);

  const wsUrl = resolveWsUrl();
  ws = new WebSocket(wsUrl);
  ws.onopen = () => {
    log(`[ws] connected url=${wsUrl}`);
    sendJson({
      type: "hello",
      room: roomId,
      client_id: clientId,
      pubkey_b64: b64FromBytes(pk),
    });
  };
  ws.onmessage = (ev) => {
    const obj = JSON.parse(ev.data);
    handleServerMsg(obj);
  };
  ws.onclose = () => {
    log("[ws] closed");
  };
  ws.onerror = () => {
    log("[ws] error");
  };
}

function disconnect() {
  if (ws) ws.close();
  ws = null;
  log("[ws] disconnect called");
}

function sendChat() {
  if (!mustRoomKey()) return;
  const s = $("msgInput").value;
  if (!s) return;
  $("msgInput").value = "";

  const pt = textEnc.encode(s);
  const nonce = new Uint8Array(random_nonce());
  const ct = new Uint8Array(aead_encrypt(roomKey, nonce, pt, new Uint8Array()));

  sendJson({
    type: "msg",
    room: roomId,
    from: clientId,
    msg_id: randId(),
    nonce_b64: b64FromBytes(nonce),
    ciphertext_b64: b64FromBytes(ct),
  });
}

function pullHistory() {
  sendJson({
    type: "pull",
    room: roomId,
    since_seq: lastSeq,
  });
  log(`[client] pull since_seq=${lastSeq}`);
}

// UI
$("connect").onclick = () => connect().catch((e) => log(`[err] connect: ${e}`));
$("disconnect").onclick = () => disconnect();
$("send").onclick = () => sendChat();
$("pull").onclick = () => pullHistory();
$("msgInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") sendChat();
});

setUI();
log("提示：先执行 wasm-pack build 生成 web/pkg，再 cargo run 启动 server。");
