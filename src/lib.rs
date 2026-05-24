use libcrux_ml_kem::{mlkem768, MlKemPublicKey, MlKemPrivateKey, MlKemCiphertext};
use chacha20poly1305::{XChaCha20Poly1305, KeyInit, aead::Aead};
use rand::RngExt;
use std::error::Error;

// Types
pub type CryptoError = Box<dyn Error + Send + Sync>;

/// Generate a cryptographically secure random byte array of size N
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rng().fill(&mut bytes);
    bytes
}

/// Generates an ML-KEM-768 key pair.
/// Returns (public_key_bytes, private_key_bytes).
pub fn generate_keypair() -> (Vec<u8>, Vec<u8>) {
    let seed = random_bytes::<64>();
    let key_pair = mlkem768::generate_key_pair(seed);
    let ek = key_pair.public_key().as_ref().to_vec();
    let dk = key_pair.private_key().as_ref().to_vec();
    (ek, dk)
}

/// Runs ML-KEM-768 encapsulation.
/// Returns (ciphertext, shared_secret).
pub fn encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32]), CryptoError> {
    let array: [u8; 1184] = ek_bytes
        .try_into()
        .map_err(|_| "Invalid public key length (must be 1184 bytes)")?;
    
    let ek = MlKemPublicKey::from(array);
    if !mlkem768::validate_public_key(&ek) {
        return Err("Invalid public key (failed validation)".into());
    }
    
    let seed = random_bytes::<32>();
    let (ct, ss) = mlkem768::encapsulate(&ek, seed);
    Ok((ct.as_ref().to_vec(), ss))
}

/// Runs ML-KEM-768 decapsulation.
/// Returns the recovered 32-byte shared secret.
pub fn decapsulate(dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<[u8; 32], CryptoError> {
    let dk_array: [u8; 2400] = dk_bytes
        .try_into()
        .map_err(|_| "Invalid private key length (must be 2400 bytes)")?;
    
    let ct_array: [u8; 1088] = ct_bytes
        .try_into()
        .map_err(|_| "Invalid ciphertext length (must be 1088 bytes)")?;
        
    let dk = MlKemPrivateKey::from(dk_array);
    let ct = MlKemCiphertext::from(ct_array);
    
    let ss = mlkem768::decapsulate(&dk, &ct);
    Ok(ss)
}

/// Encrypts data using XChaCha20-Poly1305 with a 32-byte shared secret key.
/// Generates a random 24-byte nonce, encrypts, and returns `[nonce (24 bytes) | ciphertext]`.
pub fn encrypt_data(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| format!("Failed to initialize cipher: {}", e))?;
        
    let nonce_bytes = random_bytes::<24>();
    let ciphertext = cipher
        .encrypt(nonce_bytes.as_ref().into(), plaintext)
        .map_err(|e| format!("Encryption failed: {}", e))?;
        
    let mut payload = nonce_bytes.to_vec();
    payload.extend(ciphertext);
    Ok(payload)
}

/// Decrypts data using XChaCha20-Poly1305 with a 32-byte shared secret key.
/// Expects input to be `[nonce (24 bytes) | ciphertext]`.
pub fn decrypt_data(key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if payload.len() < 24 {
        return Err("Payload too short (must contain 24-byte nonce)".into());
    }
    
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| format!("Failed to initialize cipher: {}", e))?;
        
    let (nonce_bytes, ciphertext) = payload.split_at(24);
    let plaintext = cipher
        .decrypt(nonce_bytes.into(), ciphertext)
        .map_err(|e| format!("Decryption failed: {}", e))?;
        
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mlkem_roundtrip() {
        let (ek, dk) = generate_keypair();
        assert_eq!(ek.len(), 1184);
        assert_eq!(dk.len(), 2400);

        let (ct, ss_enc) = encapsulate(&ek).expect("encapsulate failed");
        assert_eq!(ct.len(), 1088);

        let ss_dec = decapsulate(&dk, &ct).expect("decapsulate failed");
        assert_eq!(ss_enc, ss_dec);
    }

    #[test]
    fn test_chacha_roundtrip() {
        let key = random_bytes::<32>();
        let msg = b"This is a secret message!";

        let encrypted = encrypt_data(&key, msg).expect("encrypt failed");
        assert!(encrypted.len() > 24); // at least 24 bytes nonce + ciphertext

        let decrypted = decrypt_data(&key, &encrypted).expect("decrypt failed");
        assert_eq!(decrypted, msg);
    }

    #[test]
    fn test_full_hybrid_flow() {
        // Server generates keys
        let (ek_server, dk_server) = generate_keypair();

        // Client encapsulates to server's public key
        let (ct_to_server, ss_client) = encapsulate(&ek_server).expect("encapsulate failed");

        // Client encrypts message to server
        let msg = b"Hello, post-quantum server!";
        let encrypted_msg = encrypt_data(&ss_client, msg).expect("client encrypt failed");

        // Server decapsulates and decrypts
        let ss_server = decapsulate(&dk_server, &ct_to_server).expect("server decapsulate failed");
        assert_eq!(ss_client, ss_server);

        let decrypted_msg = decrypt_data(&ss_server, &encrypted_msg).expect("server decrypt failed");
        assert_eq!(decrypted_msg, msg);
    }
}
