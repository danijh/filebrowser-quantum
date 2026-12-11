# Spesifikasi Format Container Enkripsi Klien (FBQENC v1)

Tujuan: format file enkripsi end-to-end yang platform-agnostic — dapat diimplementasikan ulang di web (Web Crypto API), mobile (Android Keystore/JCA, iOS CryptoKit), dan desktop (Go/Rust/dll) tanpa kompatibilitas terbalik.

Prinsip:

- Backend **tidak pernah** melihat plaintext. Ia hanya menyimpan byte ciphertext apa adanya.
- Setiap file punya **file key** acak 256-bit sendiri. File key di-wrap oleh **master KEK** milik user.
- Master KEK diturunkan dari passphrase user via KDF (Argon2id atau PBKDF2-SHA256).
- Algoritma hanya memakai primitif yang tersedia di semua platform target:
  - AES-256-GCM (Web Crypto, JCA, CryptoKit, Go `x/crypto`)
  - Argon2id (RFC 9106) dan PBKDF2-SHA256
- Semua integer **little-endian** kecuali dinyatakan lain.

## 1. Deteksi file terenkripsi

Tiga lapis, berurutan dari yang paling otoritatif:

1. **Magic bytes** di awal file: `"FBQENC"` (6 byte) — cek ini pertama saat download/preview.
2. **Ekstensi** `.enc` ditambahkan ke nama asli: `report.pdf` → `report.pdf.enc`. Murni petunjuk UX; magic bytes tetap penentu.
3. **Kolom status di database** (`resources.encrypted` / serupa) — untuk badge di listing tanpa fetch byte pertama.

## 2. Header container (fixed 128 byte)

| Offset | Size | Field | Keterangan |
|---:|---:|---|---|
| 0 | 6 | `magic` | ASCII `"FBQENC"` |
| 6 | 1 | `version` | `0x01` |
| 7 | 1 | `flags` | reserved, `0x00` |
| 8 | 8 | `plaintext_size` | u64 LE, ukuran plaintext dalam byte |
| 16 | 12 | `wrap_nonce` | nonce AES-GCM untuk unwrap file key |
| 28 | 48 | `wrapped_key` | `AES-256-GCM(master_kek, wrap_nonce, file_key, wrap_aad)` → 32B ct + 16B tag |
| 76 | 4 | `chunk_size` | u32 LE, ukuran plaintext per chunk (default 4 MiB = `0x00400000`) |
| 80 | 4 | `chunk_count` | u32 LE, `ceil(plaintext_size / chunk_size)`; `0` untuk file kosong |
| 84 | 12 | `base_nonce` | nonce dasar acak 12 byte; nonce chunk diturunkan (lihat §3) |
| 96 | 32 | `key_check` | fingerprint master key: `SHA-256(master_secret)` mentah, atau semua `0x00` bila tidak ada |

Total header: **128 byte**.

### AAD untuk wrap/unwrap file key

Agar `wrapped_key` terikat ke parameter file (anti swap/tamper header), GCM wrap memakai AAD kanonik:

```
wrap_aad = magic[6] || version[1] || flags[1] || plaintext_size u64 LE
         || chunk_size u32 LE || chunk_count u32 LE || base_nonce[12]
```

Konsekuensi: mengubah `plaintext_size`, `chunk_size`, `chunk_count`, atau `base_nonce` di header membuat unwrap file key gagal. `wrap_nonce` dan `wrapped_key` sendiri tidak masuk AAD (keduanya adalah output/parameter operasi wrap).

### Aturan validasi header

Parser **harus** menolak file jika salah satu gagal:

- `magic` + `version` tidak cocok persis; `version` tidak dikenal → error "format tidak didukung".
- `chunk_size` di luar `[4096, 64 MiB]` → corrupt.
- `chunk_count != ceil(plaintext_size / chunk_size)` (dengan `0` untuk size 0) → corrupt.
- **Exact-length check**: ukuran ciphertext on-disk harus tepat
  `128 + (chunk_count - 1) * (chunk_size + 16) + last_chunk_len + 16`
  untuk `chunk_count > 0`, dan tepat `128` untuk file kosong — di mana
  `last_chunk_len = plaintext_size - (chunk_count - 1) * chunk_size`.
  Panjang file yang lebih pendek/panjang → corrupt (mendeteksi truncasi & data tambahan).
- `key_check` **tidak masuk AAD** — parser lama mengabaikannya; ia hanya petunjuk pemilihan key pada keyring multi-secret (§4). Mengubahnya tidak merusak unwrap file key (kegagalan hanya salah pilih key → coba key lain).

## 3. Chunk data & nonce deterministik

Setelah header, file tersusun dari `chunk_count` record berurutan:

```
[ ciphertext: n byte ][ tag: GCM 16 byte ]
```

- `n = chunk_size` untuk semua chunk kecuali terakhir; chunk terakhir `n = plaintext_size mod chunk_size` (atau `chunk_size` jika habis dibagi).
- File kosong (`plaintext_size = 0`) → tidak ada chunk; ciphertext total = 128 byte header.

### Derivasi nonce per chunk (tanpa collision)

Nonce **tidak disimpan per chunk** — diturunkan deterministik dari `base_nonce` dan index:

```
tail_i      = u64BE( base_nonce[4..12] sebagai u64 BE  XOR  chunk_index )
nonce_i[12] = base_nonce[0..4] || u64BE(tail_i)
```

- `chunk_index` u32, di-zero-extend ke u64 sebelum XOR.
- Karena index unik per chunk dalam satu file, nonce dijamin unik — **tidak ada risiko nonce collision** seperti nonce acak (birthday bound), dan tetap memungkinkan random-access decrypt.
- Batas: `chunk_count <= 2^32 - 1` (sudah dibatasi field u32); pada `chunk_size` maksimum 64 MiB ini mencakup file ~256 TiB per container.

### AAD per chunk

```
AAD_i = magic[6] || version[1] || chunk_index u32 LE || plaintext_size u64 LE
```

- `plaintext_size` mengikat field header ke autentikasi chunk.
- Efek: chunk tidak bisa dipindah urutan, dihapus dari tengah, atau diubah tanpa terdeteksi; chunk terakhir juga terikat ukurannya via GCM tag.

## 4. Master key envelope & keyring (IndexedDB lokal + server)

Sejak keyring, satu scope user dapat memegang **beberapa master secret** (mis. key lama pra-rotasi, key yang diadopsi dari device lain, atau secret dari passkey/recovery). Tiap secret punya envelope sendiri; kunci map adalah fingerprint `keyId` = 16 hex char pertama dari `SHA-256(master_secret)` (sama dengan prefix `masterCheck`). Envelope tanpa `masterCheck` memakai id sementara `env:<envelopeId>` sampai pertama kali di-unlock lalu di-upgrade.

Dokumen server berbentuk keyring:

```json
{ "v": 3, "primary": "<keyId>", "keys": { "<keyId>": { ...envelope v2... } },
  "keyIds": { "<envelopeKeyId>": "<secretKeyId>" } }
```

`primary` = key untuk enkripsi baru; `keyIds` memetakan id envelope ke id secret (untuk mencocokkan fingerprint header).

Sumber kebenaran ada dua lapis:

1. **IndexedDB per browser/device** — cache cepat; simpan keyring (`kr:<scope>`) + CryptoKey per secret (`kek:<scope>:<keyId>`).
2. **Server per user** (`users.encryption_envelope`, endpoint `/api/encryption/envelope`) — memungkinkan device/browser baru unlock hanya dengan passphrase. Envelope tetap ciphertext; passphrase tidak pernah keluar klien → zero-knowledge terjaga.

Aturan sinkronisasi (**merge, bukan first-writer-wins**):

- `PUT` mengirim seluruh keyring lokal; server menyimpan **union per keyId** — key yang belum dikenal ditambah, key yang sudah ada tidak pernah ditimpa (keyId sama = secret sama, envelope mana pun membuka secret yang sama). Response mengembalikan dokumen hasil merge agar klien mengadopsi key yang belum dimilikinya.
- Device tanpa keyring lokal **mengadopsi** keyring server (menulis ke IndexedDB) lalu unlock normal dengan passphrase.
- Satu passphrase umumnya membuka **semua** envelope keyring (unlock massal per session); key yang gagal di-skip.
- `DELETE /api/encryption/envelope` tersedia tapi tidak dipicu otomatis — menghapus keyring lokal ("lupakan device ini") tidak boleh memutus device lain.

Fallback tanpa server copy: file ekspor/impor (§4.1) atau recovery blob (§4.3).

```
[ kdf_id u8 ][ salt 16 byte ][ kdf_params (variable) ][ verifier 28 byte ]
```

- `kdf_id`: `0x01` = Argon2id, `0x02` = PBKDF2-SHA256.
- Argon2id params (disimpan eksplisit): `memory_cost` u32 LE (KiB), `iterations` u32 LE, `parallelism` u32 LE. Default: `m=65536 KiB (64 MiB)`, `t=3`, `p=1`.
- PBKDF2 params: `iterations` u32 LE. Default: `600000`, hash SHA-256.
- Keluaran KDF selalu 32 byte → `master_kek`.
- `verifier` = `nonce(12) || AES-256-GCM(master_kek, nonce, "FBQENC-KEYCHECK-v1")` → 12 + 16 = 28 byte. Memvalidasi passphrase saat unlock; salah passphrase → GCM tag gagal.
- `masterCheck` (opsional, envelope v2+) = `base64(SHA-256(master_secret))` — fingerprint master secret untuk mendeteksi envelope/blob yang membungkus secret berbeda. Diverifikasi setelah setiap unwrap (passphrase, recovery, passkey); tidak cocok → `FbqencError('auth')`, bukan key salah yang diam-diam dipakai. Field additive — `envId` tidak berubah, envelope lama ter-upgrade otomatis saat unlock passphrase berikutnya.

### 4.1 File ekspor/impor envelope (lintas device)

Envelope dapat diekspor sebagai file JSON untuk dipindahkan ke browser/device lain. Envelope **tidak** mengandung KEK maupun passphrase — file ini tidak bisa dipakai tanpa passphrase, jadi aman disimpan/dikirim biasa.

```json
{
  "type": "fbqenc-master-key",
  "v": 1,
  "scope": "user:<username>",
  "kdf": "PBKDF2-SHA256",
  "kdfId": 2,
  "iterations": 600000,
  "salt": "<base64 16 byte>",
  "verifier": "<base64>"
}
```

- `scope` hanya petunjuk; saat impor, envelope disimpan di scope user yang sedang login (KEK yang dihasilkan identik karena salt+kdf sama).
- `kdfId=1` (Argon2id) membawa `memoryKiB`, `iterations`, `parallelism` alih-alih `iterations` tunggal.
- Nama file disarankan `fbqenc-master-key-<user>.json`; ekstensi `.fbqkey` juga boleh.
- Impor wajib memvalidasi field & ukuran base64; verifikasi passphrase tetap dilakukan lazim lewat `verifier` saat unlock pertama.

### 4.2 Share-link bundle (`encShare`)

Agar penerima share link bisa mendekripsi file `.enc` tanpa master key pemilik, pembuat share dapat menyertakan **bundle enkripsi** di pengaturan share (field `encShare`):

```json
{
  "kdf": "PBKDF2-SHA256",
  "kdfId": 2,
  "iterations": 600000,
  "salt": "<base64 16 byte>",
  "wrapNonce": "<base64 12 byte>",
  "wrappedKey": "<base64 48 byte>",
  "verifier": "<base64>"
}
```

- `salt`+`iterations`+`kdfId` → `share_kek` (PBKDF2-SHA256 → AES-256-GCM, non-extractable). `verifier` = `nonce(12) || AES-256-GCM(share_kek, "FBQENC-KEYCHECK-v1")`, sama seperti §4.
- `wrappedKey` = `AES-256-GCM(share_kek, wrapNonce, file_key, AAD_wrap)` dengan `AAD_wrap` **identik** dengan AAD wrap di header (§2) — jadi wrap terikat ke `plaintext_size`, `chunk_size`, `chunk_count`, `base_nonce` file tsb. Chunk ciphertext tidak diubah sama sekali; hanya wrap file key yang dibungkus ulang di bawah `share_kek`.
- Passphrase share dikomunikasikan di luar band oleh pembuat share. Tanpa passphrase, `.enc` di share tetap ciphertext mentah.
- Bundle terekspos lewat `GET /public/api/share/info` — aman karena semua materi kunci tetap terenkripsi.

### 4.3 Envelope v2 — master secret ter-wrap (passphrase bisa diganti)

Envelope v1 menurunkan `master_kek` langsung dari passphrase — passphrase tidak
bisa diganti tanpa meng-enkripsi ulang semua file. Envelope **v2** membungkus
master secret acak:

```
master_secret = random 32 byte                     // file-wrap key sesungguhnya
kek_pass      = KDF(passphrase, salt, params)      // sama seperti v1
wrapped_key   = nonce(12) || AES-256-GCM(kek_pass, nonce,
                  master_secret, AAD="fbqenc-envelope-v2")
envelope v2   = field v1 + wrapped_key
```

- File `.enc` tidak berubah — file key tetap di-wrap `master_secret`.
- Ganti passphrase = derive `kek_pass` baru → wrap ulang `master_secret` yang
  sama → update envelope. Tidak menyentuh file.
- File ekspor/impor membawa `wrappedKey` (lihat §4.1); `v` di-set 2 bila ada.

### 4.4 Recovery blob (server-side, per user)

Untuk skenario lupa passphrase / ganti perangkat, klien dapat membuat
**recovery blob** yang membungkus `master_secret` di bawah KDF dari
mnemonic 12 kata (BIP-39-style, checksum 4-bit):

```
kek_rec       = KDF(mnemonic, salt_rec, params)    // Argon2id default
wrapped_key   = nonce(12) || AES-256-GCM(kek_rec, nonce,
                  master_secret, AAD="fbqenc-recovery-v1")
blob          = { v:1, kdf, kdfId, params, salt, verifier, wrappedKey }
```

- Blob disimpan server-side per user (kolom `users.encryption_recovery`),
  diupdate atomik — server tidak pernah melihat mnemonic atau master secret.
- Unlock via recovery: mnemonic → `kek_rec` → verifikasi `verifier` → unwrap
  `master_secret` → import sebagai wrap key. Passphrase tidak dibutuhkan.
- Mnemonic hanya ditampilkan sekali saat setup; yang "hilang" hanyalah
  passphrase — recovery code adalah satu-satunya jalan masuk.

### 4.5 Passkey unlock (WebAuthn PRF, server-side per user)

Alternatif passphrase: platform authenticator (Touch ID, Windows Hello,
fingerprint Android, security key) dengan ekstensi **PRF** WebAuthn.

```
prf_out       = PRF_eval(credential, salt)          // 32 byte, stabil per salt
kek_passkey   = prf_out (AES-256-GCM raw key)
wrapped       = nonce(12) || AES-256-GCM(kek_passkey, nonce,
                master_secret, AAD="fbqenc-passkey-v1")
entry         = { salt, nonce, ct, createdAt }      // per credential id
```

- Map `credentialId -> entry` disimpan server-side per user (kolom
  `users.encryption_passkeys`, endpoint `/api/encryption/passkeys`) —
  ciphertext saja; output PRF tidak pernah keluar authenticator dan tidak
  pernah dikirim/ disimpan.
- Registrasi: `navigator.credentials.create` dengan
  `prf.eval.byCredential.create=[salt]` → `prf.results.create.first` dipakai
  membungkus `master_secret` (mentah, sama seperti recovery blob).
- Unlock: `navigator.credentials.get` dengan
  `prf.eval.first=salt` → `prf.results.first` → unwrap → import CryptoKey →
  cache seperti unlock passphrase.
- Tidak ada validasi server-side: blob tidak bisa dipakai tanpa authenticator
  yang memegang credential PRF-nya (zero-knowledge tetap terjaga).
- `rp.id` = hostname situs; credential bersifat per-device — setiap device
  perlu registrasi passkey sendiri agar blob-nya bisa dibuka di device itu.

## 5. Algoritma ringkas

| Peran | Algoritma |
|---|---|
| KDF passphrase → KEK | Argon2id (default) / PBKDF2-SHA256 |
| Wrap/unwrap file key | AES-256-GCM, AAD = parameter header (§2) |
| Enkripsi data chunk | AES-256-GCM, nonce = `base_nonce XOR index` (§3) |
| File key | 32 byte acak per file |
| `base_nonce` | 12 byte acak per file |

## 6. Catatan implementasi per platform

- **Web**: AES-GCM & PBKDF2 native di Web Crypto; Argon2id via `hash-wasm` (lazy-loaded, `kdf_id=1` default untuk envelope baru; envelope `kdf_id=2` lama tetap bisa di-unlock). Streaming via `ReadableStream`/`TransformStream`.
- **Android**: `javax.crypto` AES/GCM/NoPadding + Argon2 (BouncyCastle) atau PBKDF2 (`SecretKeyFactory`).
- **iOS**: CryptoKit `AES.GCM` + `HKDF`/PBKDF2; Argon2 via library C.
- **Go/desktop**: `golang.org/x/crypto` — `argon2`, `pbkdf2`, `cipher.NewGCM`.
- Enkripsi/dekripsi harus streaming per chunk; jangan pernah buffer seluruh file di memori.
- Decoder/encoder harus mengimplementasikan **semua** aturan validasi §2 secara identik — perbedaan kecil di antaranya adalah sumber bug interoperabilitas.

## 7. Keamanan yang dijamin format

- Kerahasiaan: AES-256-GCM per chunk + file key per file (tidak ada key reuse antar file).
- Integritas: GCM tag per chunk + AAD binding index/size; wrap AAD mengikat file key ke parameter header.
- Anti-tamper header: ubah field apapun yang masuk wrap AAD → unwrap gagal; ubah `wrap_nonce`/`wrapped_key` → unwrap gagal.
- Anti nonce-reuse: nonce chunk deterministik dari index — mustahil collision.
- Anti truncasi/append: exact-length check + `chunk_count` + `plaintext_size` di AAD.
- Deteksi salah passphrase: gagal di unwrap file key (GCM tag) atau verifier master key.
- Bukan yang dijamin: kerahasiaan metadata (ukuran file, nama `.enc`); resistensi terhadap penghapusan chunk tengah tetap terdeteksi, tetapi file yang di-**rename/copy utuh** tetap ter-dekripsi normal (setara menyalin ciphertext — inheren pada enkripsi file).

## 8. Contoh layout byte (file 10 byte, chunk_size default)

```
[0..127]    header (magic "FBQENC", version 1, size=10, wrapped key,
            chunk_size=4MiB, chunk_count=1, base_nonce)
[128..137]  ciphertext 10 byte
[138..153]  GCM tag 16 byte
```

Total ciphertext on-disk: **154 byte**.
