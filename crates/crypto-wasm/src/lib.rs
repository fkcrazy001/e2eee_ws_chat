use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use wasm_bindgen::prelude::*;
use x25519_dalek::{PublicKey, StaticSecret};

fn random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("getrandom failed");
    b
}

fn random_24() -> [u8; 24] {
    let mut b = [0u8; 24];
    getrandom::getrandom(&mut b).expect("getrandom failed");
    b
}

#[wasm_bindgen]
pub struct KeyPair {
    sk: [u8; 32],
    pk: [u8; 32],
}

#[wasm_bindgen]
impl KeyPair {
    #[wasm_bindgen(getter)]
    pub fn secret_key(&self) -> Vec<u8> {
        self.sk.to_vec()
    }

    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> Vec<u8> {
        self.pk.to_vec()
    }
}

/// 生成 X25519 keypair（演示用途：sk 会暴露给 JS 保存）
#[wasm_bindgen]
pub fn gen_keypair() -> KeyPair {
    let sk_bytes = random_32();
    let sk = StaticSecret::from(sk_bytes);
    let pk = PublicKey::from(&sk);
    KeyPair {
        sk: sk_bytes,
        pk: pk.to_bytes(),
    }
}

/// X25519 ECDH：输出 32 字节 shared_secret
#[wasm_bindgen]
pub fn ecdh(secret_key: &[u8], peer_public_key: &[u8]) -> Result<Vec<u8>, JsValue> {
    if secret_key.len() != 32 || peer_public_key.len() != 32 {
        return Err(JsValue::from_str("x25519 key len must be 32"));
    }
    let mut sk_bytes = [0u8; 32];
    sk_bytes.copy_from_slice(secret_key);
    let sk = StaticSecret::from(sk_bytes);

    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(peer_public_key);
    let pk = PublicKey::from(pk_bytes);

    Ok(sk.diffie_hellman(&pk).to_bytes().to_vec())
}

/// HKDF-SHA256 派生 32 字节密钥（给 AEAD 用）
#[wasm_bindgen]
pub fn hkdf_derive_32(shared_secret: &[u8], info: &[u8]) -> Result<Vec<u8>, JsValue> {
    if shared_secret.len() != 32 {
        return Err(JsValue::from_str("shared_secret len must be 32"));
    }
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| JsValue::from_str("hkdf expand failed"))?;
    Ok(okm.to_vec())
}

/// 生成 24 字节随机 nonce（XChaCha20-Poly1305）
#[wasm_bindgen]
pub fn random_nonce() -> Vec<u8> {
    random_24().to_vec()
}

/// 生成随机 key（len 字节）
#[wasm_bindgen]
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    getrandom::getrandom(&mut b).expect("getrandom failed");
    b
}

/// XChaCha20-Poly1305 加密：返回 ciphertext（含 tag）
#[wasm_bindgen]
pub fn aead_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, JsValue> {
    if key.len() != 32 {
        return Err(JsValue::from_str("aead key len must be 32"));
    }
    if nonce.len() != 24 {
        return Err(JsValue::from_str("xchacha20 nonce len must be 24"));
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| JsValue::from_str("bad key"))?;
    let nonce = XNonce::from_slice(nonce);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| JsValue::from_str("encrypt failed"))
}

/// XChaCha20-Poly1305 解密：返回 plaintext
#[wasm_bindgen]
pub fn aead_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, JsValue> {
    if key.len() != 32 {
        return Err(JsValue::from_str("aead key len must be 32"));
    }
    if nonce.len() != 24 {
        return Err(JsValue::from_str("xchacha20 nonce len must be 24"));
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| JsValue::from_str("bad key"))?;
    let nonce = XNonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| JsValue::from_str("decrypt failed"))
}

