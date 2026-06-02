# ML-KEM + Symmetric Encryption CLI Tool (`mlkem-generator`)

A high-performance command-line utility written in Rust. It wraps `libcrux-ml-kem` (ML-KEM-768) and `chacha20poly1305` (XChaCha20-Poly1305) to support secure, post-quantum key exchange and encrypted streaming. All inputs and outputs are structured as JSON (with Base64 encoding for binary data) to interface cleanly with external processes (like Python or JS).

---

## Compilation

Build the release binary using cargo:
```bash
cargo build --release
```
The compiled executable will be located at `target/release/mlkem-generator`. You can copy it to your preferred location:
```bash
cp target/release/mlkem-generator .
```

### Unknown Linux
You can use `musl`: 

Add the MUSL target (this only need to be done once per machine).
```bash
sudo apt install musl-tools
rustup target add x86_64-unknown-linux-musl
```

And build your project with: 
```bash
cargo build --release --target x86_64-unknown-linux-musl
```

---

## Commands & Usage

All subcommands output their results to stdout as a single JSON line. If an operation fails, the tool outputs `{"error": "<description>"}` and exits with code `1`.

### 1. Key Pair Generation (`keygen`)
Generates a new ML-KEM-768 key pair.
* **Command**:
  ```bash
  ./mlkem-generator keygen
  ```
* **Output**:
  ```json
  {"ek":"<base64_encapsulation_key>","dk":"<base64_decapsulation_key>"}
  ```
  *(Note: `ek` (public key) is 1184 bytes, `dk` (private key) is 2400 bytes).*

---

### 2. Combined Encapsulation and Encryption (`encapsulate-and-encrypt`)
Run by the **client** during the handshake. It takes the server's public key (`ek`), generates a shared secret and ML-KEM ciphertext (capsule), and immediately encrypts the prompt with the shared secret.
* **Command**:
  ```bash
  echo -n "user prompt here" | ./mlkem-generator encapsulate-and-encrypt --ek "<base64_ek>" --plaintext -

  ### Or from a file
  ./mlkem-generator encapsulate-and-encrypt --ek "<base64_ek>" --plaintext - < input.txt 
  ```
* **Output**:
  ```json
  {
    "ciphertext": "<base64_mlkem_ciphertext>",
    "shared_secret": "<base64_32_byte_secret>",
    "encrypted_message": "<base64_encrypted_payload>"
  }
  ```

---

### 3. Combined Decapsulation and Decryption (`decapsulate-and-decrypt`)
Run by the **server** upon receiving the client's handshake. It recovers the shared secret using the server's private key (`dk`), and decrypts the client's prompt.
* **Command**:
  ```bash
  ./mlkem-generator decapsulate-and-decrypt --dk "<base64_dk>" --ciphertext "<base64_mlkem_ct>" --encrypted-message "<base64_encrypted_msg>"
  ```
* **Output**:
  ```json
  {
    "shared_secret": "<base64_32_byte_secret>",
    "plaintext": "user prompt here"
  }
  ```

---

### 4. Symmetric Encryption (`encrypt`)
Used by the server to encrypt streamed response chunks (e.g. 100-word buffers) using the established shared secret.
* **Command**:
  ```bash
  echo -n "AI response chunk" | ./mlkem-generator encrypt --key "<base64_shared_secret>" --plaintext -
  ```
* **Output**:
  ```json
  {"ciphertext":"<base64_encrypted_chunk>"}
  ```

---

### 5. Symmetric Decryption (`decrypt`)
Used by the client to decrypt incoming streamed response chunks.
* **Command**:
  ```bash
  ./mlkem-generator decrypt --key "<base64_shared_secret>" --ciphertext "<base64_encrypted_chunk>"
  ```
* **Output**:
  ```json
  {"plaintext":"AI response chunk"}
  ```

---

## SSE Streaming JSON Flow

Here is the recommended JSON data structure for Server-Sent Events (SSE) token streaming:

### Packet 1: Handshake + First Content Chunk
When the server starts responding, it includes the ML-KEM ciphertext once alongside the first encrypted response chunk:
```json
data: {"type": "reasoning", "ciphertext": "<base64_mlkem_ciphertext>", "content": "<base64_encrypted_chunk>"}
```
* **Client Action**:
  1. Detects `"ciphertext"`.
  2. Runs `decapsulate(dk_client, ciphertext)` to obtain and save the `shared_secret`.
  3. Decrypts `"content"` using the newly recovered `shared_secret`.

### Packets 2+: Subsequent Chunks
For all remaining chunks, the server only needs to stream the encrypted content:
```json
data: {"type": "reasoning", "content": "<base64_encrypted_chunk>"}
```
* **Client Action**:
  1. Sees no `"ciphertext"`, so it uses the `shared_secret` saved in its session memory.
  2. Decrypts `"content"` using that key and displays the tokens.

---

## Error Handling

If an error occurs, the output follows this format:
* **Output**:
  ```json
  {"error":"Error message description..."}
  ```
* **Exit Code**: `1`
