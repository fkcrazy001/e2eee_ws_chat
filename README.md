# E2EE WebSocket Chat Demo（Rust + axum + Rust→WASM）

目标：一天内能跑通的端到端加密（E2EE）IM 小 Demo。

- **服务端（Rust / axum）**：只做 WebSocket 转发与密文历史缓存；实现 `msg_id` 去重、全局递增 `seq`、离线拉取（密文）。
- **客户端（网页）**：加解密全部在浏览器本地完成，核心密码学逻辑由 **Rust 编译到 WebAssembly** 提供（`wasm-bindgen` / `wasm-pack`）。

> 注意：这是 demo 级实现，用来展示 “WASM 专精 + IM 工程认知”。真实产品还需要：成员变更 rekey、身份认证、重放防护、签名、密钥持久化策略、双棘轮等。

## 快速运行

### 1) 准备工具

- Rust toolchain（`wasm32-unknown-unknown`）
- `wasm-pack`
- （可选）`wasm-opt`（Binaryen，用于进一步压缩 wasm）

### 2) 构建 WASM（输出到 web/pkg）

在项目根目录执行：

```bash
wasm-pack build crates/crypto-wasm --release --target web --out-dir ../../web/pkg
```

（可选）进一步压缩：

```bash
wasm-opt -Oz -o web/pkg/crypto_wasm_bg.wasm web/pkg/crypto_wasm_bg.wasm
```

### 3) 启动服务端（axum）

```bash
cargo run -p server
```

打开浏览器访问：

- http://127.0.0.1:3000/

多开几个窗口，填同一个 `Room`，点击“连接”，即可看到：

1. 第一个加入的窗口会成为 **host**，生成 `room_key`
2. 新窗口加入时，host 会通过 `KEY_OFFER`（密文）分发 `room_key`
3. 群聊消息使用 `room_key` 加密，服务端看不到明文
4. 支持 `PULL` 拉取离线历史（服务端只缓存密文）

## GitHub Actions / Pages

仓库已包含：

- `CI`：push / PR 自动执行 `rustfmt`、`clippy`、`cargo test`，并构建 WASM + server。
- `Deploy GitHub Pages`：push 到 `main/master` 时自动构建 WASM，并把 `web/` 发布到 GitHub Pages。

注意：GitHub Pages 只能托管静态页面，**不会运行 axum 服务端**。如果你把服务端部署在别处，可以在 Pages URL 后追加参数指定 WebSocket 地址，例如：

- `?ws=wss://your-domain/ws`

## 协议与数据流（简化但可讲清）

### 端到端加密（群聊简化版）

1. 每个客户端生成 X25519 keypair（WASM）
2. host 生成随机 `room_key`（32 bytes，对称密钥）
3. host 与新成员做 `X25519 ECDH` 得到 `shared_secret`
4. 通过 `HKDF(shared_secret, info="room-key-wrap-v1") -> wrap_key`
5. host 使用 `XChaCha20-Poly1305(wrap_key)` 加密 `room_key`，发送 `KEY_OFFER` 给新成员
6. 群聊消息全部用 `XChaCha20-Poly1305(room_key)` 加密，服务端只转发/存储密文

### IM 工程点（服务端）

- **去重**：基于 `msg_id` 做 LRU 去重
- **时序**：服务端为每条消息分配递增 `seq`
- **离线拉取**：客户端携带 `since_seq` 拉取服务端缓存的密文历史

## 代码结构

```text
e2ee_ws_axum_demo/
  crates/crypto-wasm/   # Rust -> WASM（X25519 / HKDF / XChaCha20-Poly1305）
  server/               # axum WebSocket relay（只处理密文 envelope）
  web/                  # 静态页面 + JS 调 wasm
```

## 已知限制（刻意简化）

- host 如果离线，服务端会重新指定 host，但新 host 并不知道旧 `room_key`（需要 rekey/密钥迁移机制，demo 不做）
- demo 为了方便演示“离线拉取后可解密”，把 `room_key` 暂存到了 `sessionStorage`（真实产品不要这样）
- 未做身份认证、签名、重放防护、成员变更 rekey、双棘轮等
