use std::io::Read;
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::Value;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mlkem_generator::{
    generate_keypair, encapsulate, decapsulate, encrypt_data, decrypt_data
};

type CliError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser)]
#[command(name = "mlkem-gen", version = "0.2.0", about = "ML-KEM + Symmetric encryption CLI")]
struct Cli {
    /// Read parameters as a single JSON object from stdin instead of CLI flags.
    /// Use this for any field that may exceed ~128KB (MAX_ARG_STRLEN), e.g.
    /// encrypted_message / ciphertext / plaintext for large payloads.
    /// Any flag NOT provided on the command line is looked up by name
    /// (snake_case) in the stdin JSON object.
    #[arg(long, global = true)]
    from_stdin: bool,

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
        ek: Option<String>,

        /// Plaintext message to encrypt. Use "-" to read raw bytes from stdin
        /// (only valid when --from-stdin is NOT set).
        #[arg(long, allow_hyphen_values = true)]
        plaintext: Option<String>,
    },

    /// Decapsulate the shared secret using a private key and decrypt the message
    DecapsulateAndDecrypt {
        /// Base64-encoded decapsulation key (private key)
        #[arg(long)]
        dk: Option<String>,

        /// Base64-encoded ML-KEM ciphertext
        #[arg(long)]
        ciphertext: Option<String>,

        /// Base64-encoded encrypted message (XChaCha20-Poly1305 payload)
        #[arg(long, alias = "encrypted-message")]
        encrypted_message: Option<String>,
    },

    /// Symmetric-encrypt a message using a shared secret key
    Encrypt {
        /// Base64-encoded 32-byte shared secret key
        #[arg(long)]
        key: Option<String>,

        /// Plaintext message to encrypt. Use "-" to read raw bytes from stdin
        /// (only valid when --from-stdin is NOT set).
        #[arg(long, allow_hyphen_values = true)]
        plaintext: Option<String>,
    },

    /// Symmetric-decrypt a message using a shared secret key
    Decrypt {
        /// Base64-encoded 32-byte shared secret key
        #[arg(long)]
        key: Option<String>,

        /// Base64-encoded encrypted message (nonce + ciphertext)
        #[arg(long)]
        ciphertext: Option<String>,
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

/// Resolve a string field: CLI flag takes precedence; otherwise looked up
/// by `field` name in the stdin JSON object (if --from-stdin was given).
fn resolve_str(cli_val: &Option<String>, stdin_json: &Option<Value>, field: &str) -> Result<String, CliError> {
    if let Some(v) = cli_val {
        return Ok(v.clone());
    }
    if let Some(json) = stdin_json {
        match json.get(field) {
            Some(Value::String(s)) => return Ok(s.clone()),
            Some(_) => return Err(format!("Field '{field}' in stdin JSON must be a string").into()),
            None => {}
        }
    }
    Err(format!(
        "Missing required field '{field}' (pass --{} or include \"{field}\" in stdin JSON with --from-stdin)",
        field.replace('_', "-")
    ).into())
}

/// Resolve plaintext bytes. CLI "-" still reads raw bytes from stdin (legacy mode,
/// only when --from-stdin is not set, since both can't read stdin at once).
/// Otherwise plaintext comes from the CLI flag directly, or from the stdin JSON
/// "plaintext" field as a UTF-8 string.
fn resolve_plaintext(cli_val: &Option<String>, stdin_json: &Option<Value>, from_stdin: bool) -> Result<Vec<u8>, CliError> {
    if let Some(v) = cli_val {
        if v == "-" {
            if from_stdin {
                return Err("plaintext '-' (read raw stdin) cannot be combined with --from-stdin".into());
            }
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf)?;
            return Ok(buf);
        }
        return Ok(v.as_bytes().to_vec());
    }
    if let Some(json) = stdin_json {
        match json.get("plaintext") {
            Some(Value::String(s)) => return Ok(s.as_bytes().to_vec()),
            Some(_) => return Err("Field 'plaintext' in stdin JSON must be a string".into()),
            None => {}
        }
    }
    Err("Missing required field 'plaintext' (pass --plaintext or include it in stdin JSON with --from-stdin)".into())
}

fn handle_main() -> Result<(), CliError> {
    let cli = Cli::parse();

    // Read the whole JSON object up front if --from-stdin is set, so each
    // subcommand can look up whatever fields it needs by name.
    let stdin_json: Option<Value> = if cli.from_stdin {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        let parsed: Value = serde_json::from_str(&buf)
            .map_err(|e| format!("Invalid JSON on stdin: {e}"))?;
        if !parsed.is_object() {
            return Err("stdin JSON must be a JSON object".into());
        }
        Some(parsed)
    } else {
        None
    };

    match cli.command {
        Commands::Keygen => {
            let (ek_bytes, dk_bytes) = generate_keypair();
            let ek = STANDARD.encode(&ek_bytes);
            let dk = STANDARD.encode(&dk_bytes);
            let response = KeygenResponse { ek, dk };
            println!("{}", serde_json::to_string(&response)?);
        }

        Commands::EncapsulateAndEncrypt { ek, plaintext } => {
            let ek_str = resolve_str(&ek, &stdin_json, "ek")?;
            let ek_bytes = STANDARD.decode(&ek_str)
                .map_err(|_| "Failed to decode 'ek' from Base64")?;
            let plain_bytes = resolve_plaintext(&plaintext, &stdin_json, cli.from_stdin)?;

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
            let dk_str = resolve_str(&dk, &stdin_json, "dk")?;
            let ct_str = resolve_str(&ciphertext, &stdin_json, "ciphertext")?;
            let em_str = resolve_str(&encrypted_message, &stdin_json, "encrypted_message")?;

            let dk_bytes = STANDARD.decode(&dk_str)
                .map_err(|_| "Failed to decode 'dk' from Base64")?;
            let ct_bytes = STANDARD.decode(&ct_str)
                .map_err(|_| "Failed to decode 'ciphertext' from Base64")?;
            let msg_bytes = STANDARD.decode(&em_str)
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
            let key_str = resolve_str(&key, &stdin_json, "key")?;
            let key_bytes = STANDARD.decode(&key_str)
                .map_err(|_| "Failed to decode 'key' from Base64")?;
            let key_array: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| "Invalid key size (must be 32 bytes)")?;
            let plain_bytes = resolve_plaintext(&plaintext, &stdin_json, cli.from_stdin)?;

            let enc_bytes = encrypt_data(&key_array, &plain_bytes)?;
            let response = EncryptResponse {
                ciphertext: STANDARD.encode(&enc_bytes),
            };
            println!("{}", serde_json::to_string(&response)?);
        }

        Commands::Decrypt { key, ciphertext } => {
            let key_str = resolve_str(&key, &stdin_json, "key")?;
            let ct_str = resolve_str(&ciphertext, &stdin_json, "ciphertext")?;

            let key_bytes = STANDARD.decode(&key_str)
                .map_err(|_| "Failed to decode 'key' from Base64")?;
            let key_array: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| "Invalid key size (must be 32 bytes)")?;
            let ct_bytes = STANDARD.decode(&ct_str)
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
        if let Ok(json) = serde_json::to_string(&response) {
            println!("{}", json);
        } else {
            eprintln!("Error serializing error response: {}", e);
        }
        std::process::exit(1);
    }
}
