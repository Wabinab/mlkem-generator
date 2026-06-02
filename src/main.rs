use std::io::Read;
use clap::{Parser, Subcommand};
use serde::Serialize;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mlkem_generator::{
    generate_keypair, encapsulate, decapsulate, encrypt_data, decrypt_data
};



#[derive(Parser)]
#[command(name = "mlkem-gen", version = "0.1.1", about = "ML-KEM + Symmetric encryption CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a public/private ML-KEM-768 key pair
    Keygen,

    /// Establish a shared secret using a public key and encrypt a plaintext message with it
    EncapsulateAndEncrypt {
        /// Base64-encoded encapsulation key (public key)
        #[arg(long)]
        ek: String,
        
        /// Plaintext message to encrypt, 
        #[arg(long, allow_hyphen_values = true)]
        plaintext: String,
    },

    /// Decapsulate the shared secret using a private key and decrypt the message
    DecapsulateAndDecrypt {
        /// Base64-encoded decapsulation key (private key)
        #[arg(long)]
        dk: String,

        /// Base64-encoded ML-KEM ciphertext
        #[arg(long)]
        ciphertext: String,

        /// Base64-encoded encrypted message (XChaCha20-Poly1305 payload)
        #[arg(long, alias = "encrypted-message")]
        encrypted_message: String,
    },

    /// Symmetric-encrypt a message using a shared secret key
    Encrypt {
        /// Base64-encoded 32-byte shared secret key
        #[arg(long)]
        key: String,

        /// Plaintext message to encrypt 
        #[arg(long, allow_hyphen_values = true)]
        plaintext: String,
    },

    /// Symmetric-decrypt a message using a shared secret key
    Decrypt {
        /// Base64-encoded 32-byte shared secret key
        #[arg(long)]
        key: String,

        /// Base64-encoded encrypted message (nonce + ciphertext)
        #[arg(long)]
        ciphertext: String,
    },
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Serialize)]
struct KeygenResponse {
    ek: String,
    dk: String,
}

#[derive(Serialize)]
struct EncapsulateAndEncryptResponse {
    ciphertext: String,
    shared_secret: String,
    encrypted_message: String,
}

#[derive(Serialize)]
struct DecapsulateAndDecryptResponse {
    shared_secret: String,
    plaintext: String,
}

#[derive(Serialize)]
struct EncryptResponse {
    ciphertext: String,
}

#[derive(Serialize)]
struct DecryptResponse {
    plaintext: String,
}

// Helper: read plaintext from a file or stdin
fn read_plaintext(arg: &str) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if arg == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        // If not stdin, treat as raw bytes (UTF-8 string, but we keep as bytes)
        // This allows future binary data if base64 is used, but for simplicity we take as bytes.
        Ok(arg.as_bytes().to_vec())
    }
}

fn handle_main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();
    
    match cli.command {
        Commands::Keygen => {
            let (ek_bytes, dk_bytes) = generate_keypair();
            let ek = STANDARD.encode(&ek_bytes);
            let dk = STANDARD.encode(&dk_bytes);
            let response = KeygenResponse { ek, dk };
            println!("{}", serde_json::to_string(&response)?);
        }
        
        Commands::EncapsulateAndEncrypt { ek, plaintext } => {
            let ek_bytes = STANDARD.decode(&ek)
                .map_err(|_| "Failed to decode 'ek' from Base64")?;
            let plain_bytes = read_plaintext(&plaintext)?;
            
            let (ct_bytes, ss_bytes) = encapsulate(&ek_bytes)?;
            let enc_bytes = encrypt_data(&ss_bytes, &plain_bytes)?;
            
            let response = EncapsulateAndEncryptResponse {
                ciphertext: STANDARD.encode(&ct_bytes),
                shared_secret: STANDARD.encode(&ss_bytes),
                encrypted_message: STANDARD.encode(&enc_bytes),
            };
            println!("{}", serde_json::to_string(&response)?);
        }
        
        Commands::DecapsulateAndDecrypt { dk, ciphertext, encrypted_message } => {
            let dk_bytes = STANDARD.decode(&dk)
                .map_err(|_| "Failed to decode 'dk' from Base64")?;
            let ct_bytes = STANDARD.decode(&ciphertext)
                .map_err(|_| "Failed to decode 'ciphertext' from Base64")?;
            let msg_bytes = STANDARD.decode(&encrypted_message)
                .map_err(|_| "Failed to decode 'encrypted_message' from Base64")?;
                
            let ss_bytes = decapsulate(&dk_bytes, &ct_bytes)?;
            let plain_bytes = decrypt_data(&ss_bytes, &msg_bytes)?;
            let plaintext = String::from_utf8(plain_bytes)
                .map_err(|_| "Decrypted plaintext is not valid UTF-8")?;
                
            let response = DecapsulateAndDecryptResponse {
                shared_secret: STANDARD.encode(&ss_bytes),
                plaintext,
            };
            println!("{}", serde_json::to_string(&response)?);
        }
        
        Commands::Encrypt { key, plaintext } => {
            let key_bytes = STANDARD.decode(&key)
                .map_err(|_| "Failed to decode 'key' from Base64")?;
            let key_array: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| "Invalid key size (must be 32 bytes)")?;
            let plain_bytes = read_plaintext(&plaintext)?;
                
            let enc_bytes = encrypt_data(&key_array, &plain_bytes)?;
            let response = EncryptResponse {
                ciphertext: STANDARD.encode(&enc_bytes),
            };
            println!("{}", serde_json::to_string(&response)?);
        }
        
        Commands::Decrypt { key, ciphertext } => {
            let key_bytes = STANDARD.decode(&key)
                .map_err(|_| "Failed to decode 'key' from Base64")?;
            let key_array: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| "Invalid key size (must be 32 bytes)")?;
            let ct_bytes = STANDARD.decode(&ciphertext)
                .map_err(|_| "Failed to decode 'ciphertext' from Base64")?;
                
            let plain_bytes = decrypt_data(&key_array, &ct_bytes)?;
            let plaintext = String::from_utf8(plain_bytes)
                .map_err(|_| "Decrypted plaintext is not valid UTF-8")?;
                
            let response = DecryptResponse { plaintext };
            println!("{}", serde_json::to_string(&response)?);
        }
    }
    
    Ok(())
}

fn main() {
    if let Err(e) = handle_main() {
        let response = ErrorResponse {
            error: e.to_string(),
        };
        // Print error response as JSON to stdout
        if let Ok(json) = serde_json::to_string(&response) {
            println!("{}", json);
        } else {
            eprintln!("Error serializing error response: {}", e);
        }
        std::process::exit(1);
    }
}
