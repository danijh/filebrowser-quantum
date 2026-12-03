# Rencana: Dukungan S3-Compatible Storage (Native, Go)

Tujuan: menambahkan sumber storage S3-compatible (AWS S3, MinIO, Cloudflare R2, Wasabi, Backblaze B2, dsb.) sebagai `server.sources` di filebrowser, dengan dukungan upload/download besar dan presigned URL.

## Konteks arsitektur saat ini

- Backend: Go (`backend/`), frontend: Vue/TypeScript (`frontend/`).
- Semua storage saat ini diasumsikan path filesystem lokal:
  - `server.sources` hanya menerima `path` lokal (`backend/pkg/settings/config.go`).
  - `internal/adapters/fs/files/files.go` (~1100 baris) + `mime.go` (~700 baris) memakai `os.Open`, `os.Stat`, `os.Remove`, `filepath` langsung.
  - Indexer (`backend/pkg/indexing`), preview, ffmpeg, WebDAV, share, copy/move — semua berbasis path nyata.
- `spf13/afero` ada di go.mod tapi nyaris tidak dipakai.

## Hasil pemetaan Fase 0.1 (sudah dikerjakan)

**Skala call-site filesystem (non-test):**

- ~650 pemanggilan `os.*` di **60 file** non-test. Terbanyak: `os.Stat` (145), `os.WriteFile` (141), `os.MkdirAll` (85), `os.Remove` (70), `os.ReadFile` (66), `os.Symlink` (65), `os.Open` (41), `os.Lstat` (39), `os.Chtimes` (20), `os.ReadDir` (13), `os.Rename` (5), dll.
- `filepath.Join/Dir/Base/Ext/Clean` dipakai di mana-mana (~1000+) — aman, karena manipulasi string path tetap valid untuk object key S3 (separator `/`).

**File terpadat:**

| Package | File | Jumlah call os.* |
|---|---|---|
| internal/web | archive.go | 42 |
| internal/web | resource.go | 14 |
| internal/web | quota_helpers.go | 11 |
| internal/web | webdav_uploads.go | 9 |
| internal/adapters/fs | fileutils/file.go | 25 |
| internal/adapters/fs | files/files.go | 17 |
| internal/adapters/fs | diskcache/file_cache.go | 12 |
| pkg/indexing | indexingFiles.go | 9 |
| internal/preview | preview.go, doc.go | 12 |

**Temuan arsitektur kunci:**

1. Semua operasi berpusat pada **`realPath` string**: `Index.GetRealPath*()` me-join `idx.Path` (source root) + index path → string absolut → dioper `os.*` di seluruh layer (web handler → files.Service → indexing). Tidak ada interface filesystem yang dilewatkan lewat signature.
2. `GetRealPath` melakukan **symlink resolution** (`iteminfo.ResolveSymlinks`, `filepath.EvalSymlinks`, `os.Lstat`) + containment check (`ensureResolvedContained` via `PathWithinRoot`). Untuk S3 harus di-branch: virtual path tidak punya symlink.
3. `resolvePathContext` di `indexingFiles.go` melakukan `os.Lstat` langsung.

**Strategi yang dipilih — path-prefix dispatch (bukan interface threading):**

- Pertahankan `realPath` sebagai string di seluruh codebase (hindari refactor signature ratusan fungsi).
- S3 source root direpresentasikan sebagai **virtual absolute path** (misal `/s3/<bucket>/<prefix>` atau path di bawah mount virtual), didaftarkan di registry `internal/storage` → `S3FS`.
- `filepath.Join` tetap bekerja; object key = path relatif terhadap root virtual (separator `/` natural untuk S3).
- Fungsi `os.*` diganti bertahap dengan `storage.Open/Stat/Lstat/ReadDir/Remove/...` yang dispatch berdasarkan prefix terdaftar; default = perilaku `os` persis (LocalFS pass-through).
- Branch khusus untuk S3 di `getRealPathInternal`/`ResolveSymlinks`: skip symlink resolution, `isDir` dari Stat.

## Prinsip desain

1. **Abstraksi filesystem dulu, S3 belakangan.** Perkenalkan interface `Storage`/`FileSystem` yang bisa diimplementasikan oleh `os`-backend (existing) dan `s3`-backend. Jangan refactor semua sekaligus — lakukan inkremental per fitur.
2. **S3 sebagai "read/write object store", bukan POSIX penuh.** Tidak ada symlink, permission Unix, rename atomik, named pipe. Fitur yang tidak relevan di-skip/di-stub untuk source S3.
3. **Presigned URL** untuk download/upload besar agar traffic tidak lewat backend.
4. **Kompatibilitas mundur**: source `path` lokal tetap berfungsi persis seperti sekarang.

## Tahapan pekerjaan

### Fase 0 — Fondasi abstraksi — SELESAI (2026-12-02)

- [x] 0.1 Petakan call-site filesystem — hasil di section "Hasil pemetaan".
- [x] 0.2-0.3 `internal/storage`: interface `FS`/`File`, registry per-prefix, LocalFS pass-through.
- [x] 0.4-0.5 Migrasi `os.*`→`storage.*` di indexing, adapters/fs, web, preview, ffmpeg, utils, imagemeta, quota. `filepath.Walk`→`storage.WalkDir`, `filepath.EvalSymlinks`→`storage.EvalSymlinks`, `os.SameFile`→`storage.SameFile`.
- [x] 0.6 Build `./...` hijau; test hijau: indexing, adapters, web, preview, ffmpeg, utils, imagemeta, quota.

**Detail Fase 0:** `storage.File` = Reader/ReaderAt/Seeker/Writer/Closer + Name/Stat/Sync/Truncate/Chmod/Readdir(Readdirnames/ReadDir). `storage.FS` = operasi path lengkap. `storage.Register(root,fsys)` longest-prefix; unregistered → local. `IsRemote`, `EvalSymlinks` (remote→Clean), `ErrCrossBackend`. `fileutils.MoveFile` fallback copy lintas backend. `uploadTempPath` remote→`$TMPDIR`. `readDirFileInfos` generic fallback via `File.ReadDir`. `GetDirInfo(Core)` terima `storage.File`. Sengaja tidak dimigrasi (selalu lokal): settings, database, state, diskcache, icons, analytics, cmd, scripts, ServeFile favicon.

### Fase 1 — Konfigurasi & kredensial S3 — SELESAI (2026-12-02)

- [x] 1.1 `path: s3://bucket/prefix` di `server.sources` + blok `config.s3` (`endpoint`, `region`, `accessKey`, `secretKey`, `pathStyle`, `disableSSL`, `presignTTLSeconds`). `${ENV_VAR}` expansion sudah ada.
- [x] 1.3 Virtual path `/s3/<bucket>/<prefix>` via `settings.S3VirtualPath`/`S3BucketAndPrefix` (`pkg/settings/s3.go`); `setupSources` skip `AbsPath`/`CheckPathExists` untuk S3.
- [ ] 1.2 Validasi HeadBucket saat startup (sebagian — `FS.Ping` tersedia, belum auto-ping).
- [ ] 1.4 Contoh config.yaml untuk MinIO/R2/AWS di docs.

### Fase 2 — Implementasi S3 backend — SELESAI (2026-12-02)

- [x] 2.1 `internal/storage/s3fs` pakai `aws-sdk-go-v2` + `feature/s3/transfermanager` (multipart).
- [x] 2.2 Read: Stat→HeadObject/ListObjectsV2, Open→GetObject (Range via `Range` header di `openRange`/`ReadAt`/`Seek`), ReadDir→ListObjectsV2 delimiter `/`.
- [x] 2.3 Write: staging ke temp file lokal, upload via `transfermanager.UploadObject` saat `Close`.
- [x] 2.4 Rename = CopyObject+DeleteObject; `storage.Rename` lintas backend → `ErrCrossBackend` → fallback copy di `fileutils.MoveFile`.
- [x] 2.6 Error mapping NoSuchKey→ErrNotExist, AccessDenied→ErrPermission.
- [x] Registrasi: `s3fs.RegisterSources` dipanggil di `cmd/root.go` sebelum indexing.
- [x] 2.5 Metadata Content-Type custom; 2.7 **integration test LULUS vs Backblaze B2 nyata** (`s3fs_integration_test.go`, env-gated `S3FS_IT_*`): Ping/WriteFile/ReadFile/Stat/ReadDir/Open+Seek+ReadAt/Rename/PresignGet+fetch/RemoveAll semua PASS di bucket `fb-main` region `us-west-004`. Fix bug `dirPrefix` double-prefix (`fb-it/fb-it/...`).

### Fase 3 — Download & upload besar (presigned URL) — SEBAGIAN (2026-12-02)

- [x] 3.1 Download: `storage.PresignDownload` + `PresignDownloader` interface; `ServeSingleFile` redirect 302 ke presigned GET (dengan `ResponseContentDisposition` RFC 6266) untuk path remote, GET non-range-only, share tanpa bandwidth limit. Activity/share counter tetap tercatat (302 dihitung di `downloadResponseRecordsActivity`). TTL dari `config.s3.presignTTLSeconds` (default 900s). Fallback proxy streaming bila presign gagal.
- [x] 3.3 Range requests: `s3File.Seek`/`ReadAt` pakai ranged GET; media stream endpoint tetap lewat backend (RangeOnly di-skip dari presign).
- [x] 3.2 Upload presigned (versi sederhana / hybrid): `storage.PresignUpload` + interface `PresignUploader`; endpoint `POST /api/resources/presign-upload` dan `POST /api/resources/upload-complete` (+ varian `/public/api/...` untuk share upload) di `internal/web/upload_presign.go`. Alur: presign (permission+scope+conflict+quota reserve, session lease `X-File-Upload-Session`) → browser PUT langsung ke S3 (`putPresigned` di `resources.js`, XHR + progress) → complete (HeadObject verify size, commit quota dengan prior-size yang dicapture saat presign, RefreshIndex, RecordUpload). Frontend `attemptPresignedUpload` di `upload.js`: otomatis untuk file ≤2 GiB, fallback ke chunked backend pada error apa pun; unsupported di-cache per source/share (`presignUnsupported`). **Resume**: single PUT tidak resumable — file >2 GiB tetap jalur chunked yang resumable; presign multipart = "3.2 full" (belum). **CORS bucket wajib** dikonfigurasi (PUT/GET/HEAD dari origin filebrowser).
- [x] 3.4 Quota/activity jalur presigned: reserve saat issue URL, commit saat upload-complete dengan `PriorFileSize` dari meta per-session (bukan stat ulang — object baru sudah di realPath); sesi expired di-sweep + release quota; activity `RecordUpload` saat complete.
- [ ] 3.2-full Upload presigned multipart (CreateMultipartUpload + presign per part + Complete) untuk resume file besar — belum.
- [x] CORS helper: `filebrowser b2 cors <bucket> --origin <origin>` (repeatable) — `b2_update_bucket` corsRules via `internal/b2.UpdateBucketCORS`; default ops `s3_put,s3_get,s3_head`, headers `content-type`. Perhatian: B2 me-replace seluruh rule list tiap update (tidak ada merge). Butuh key dengan capability `writeBuckets`.

### Fase 4b — Provisioning B2 (control plane) — SELESAI (2026-12-02)

- [x] `internal/b2`: Native API client (`b2_authorize_account`, `b2_list_buckets`, `b2_create_bucket`, `b2_create_key`) — terpisah dari data path S3. `s3ApiUrl` dari authorize response dipakai langsung (format `apiNNN` baru tidak mengandung region).
- [x] `filebrowser b2 provision <client> --bucket X`: buat app key dengan `namePrefix=clients/<client>/` + capabilities `listBuckets,listFiles,readFiles,writeFiles,deleteFiles` (tanpa `listAllBucketNames`), lalu cetak snippet `server.sources` siap pakai (endpoint/region diturunkan dari `apiUrl`).
- [x] `b2 provision` + quota integration: flag `--user`, `--scope` (default `/`), `--quota-bytes`, `--quota-meter` — me-route lewat init DB dan memanggil `syncUserScopes` langsung (package-based quota per klien). Bila source belum ada di config, warning + command `user scope-sync` siap-jalan dicetak.
- [x] `filebrowser b2 buckets` (list bucket) dan `filebrowser b2 create-bucket <name>` (allPrivate; butuh master/provisioning key).
- [x] Kredensial provisioning via env `B2_KEY_ID`/`B2_APP_KEY` — master key tidak masuk config filebrowser.

### Fase 4 — Integrasi fitur — SEBAGIAN (2026-12-02)

- [x] 4.1 Indexing: scanner sudah lewat `storage.*` — `WalkDir`/`ReadDir` s3fs memetakan ke ListObjectsV2; index tetap di SQLite.
- [x] 4.2 Preview/ffmpeg: `internal/ffmpeg/remote.go` — `resolveMediaInput` me-resolve path remote ke presigned https URL (`StreamHTTP`); diterapkan di `ProbeFile`, `GetMediaDuration`, `DetectEmbeddedSubtitles`, `ExtractSubtitle`, `VideoPreview`, `ConvertHEICToJPEG`/`ConvertImageToJPEG`. `ProtocolWhitelist` ffmpeg diperluas `file,pipe,http,https` (input tetap tervalidasi — URL caller ditolak). imagemeta/exif sudah via `storage` ReaderAt.
- [x] 4.3 Archive create/extract & duplicates: sudah lewat `storage.*` (WalkDir/Open/OpenFile) — zip/tar stream object S3 lewat backend; extract menulis via staged temp + multipart.
- [x] 4.4 Share: download share → presigned redirect (counted); upload share → staged temp + multipart. **WebDAV: di-scope out** — `webdav.Dir` (x/net) hanya OS filesystem; handler return 501 untuk scope remote.
- [x] 4.5 Frontend: terverifikasi E2E — presigned PUT direct ke B2 200 OK; fallback chunked otomatis; progress bar upload normal.
- [ ] Catatan semantik S3: empty dir tidak persist (Mkdir no-op); chmod/chtimes/symlink tidak didukung; rename = copy+delete (non-atomik).

### Fase 5 — Hardening & rilis — SELESAI (2026-12-03)

- [x] 5.1 Global toggle: tidak diperlukan — konfigurasi per-source (`path: s3://...`) sudah menjadi toggle implisit; source hanya aktif bila dikonfigurasi. Didokumentasikan di README.
- [x] 5.2 Observability: codebase tidak punya infra metrik (tanpa prometheus); audit trail sudah via access log + activity records + `go-logger` (debug/info/warning). Metrik latency/error rate S3 = deferred (butuh infra metrik baru).
- [x] 5.3 Security review: `s3fs.key()` selalu prepend prefix → tidak bisa escape bucket/prefix; `filepath.Clean` menghilangkan `..`; tidak ada credential/secret di log (hanya `registered s3 source`); presign TTL default 900s via `presignTTLSeconds`; **fix**: `presignUploadMeta` kini bind ke `username`+`shareHash` — `upload-complete` menolak session user/share lain.
- [x] 5.4 Migrasi: `migrate` tidak terpengaruh (source baru, aditif); `go test ./cmd/` gagal hanya karena fixture path environment (`/_docker/src/...`) — pre-existing, bukan S3.
- [x] 5.5 Docs: README section "S3-compatible sources" + contoh config; CHANGELOG "Unreleased (danijh fork)"; swagger regenerated (`swag init` → `swagger/docs/*`, termasuk endpoint presign-upload/upload-complete + varian public).

### Verifikasi E2E produksi (2026-12-03)

- Source `s3://fb-main/clients/test` di docker-compose live: list/upload/download OK.
- Presigned PUT direct browser→B2 **200 OK** setelah CORS rule (`b2 cors` / console) untuk origin `http://localhost:8030`; fallback chunked otomatis saat presign/CORS gagal.
- Bug fix selama E2E: `s3File.Read` tidak advance `pos` → preview gambar corrupt (fixed); `S3VirtualPath` double-slash + empty-prefix stat (fixed); statfs partition usage untuk remote (fixed); sidebar usage bar "1 byte" untuk remote tanpa quota (fixed).

## Risiko utama

- **Refactor filesystem luas**: codebase tightly coupled ke `os`/path string. Fase 0 adalah bagian terbesar dan harus diselesaikan hati-hati, inkremental, test-driven.
- **Semantik POSIX vs object store**: rename, permission, symlink, empty dir — perlu keputusan eksplisit per fitur.
- **Fitur berat (ffmpeg, preview, archive)** butuh file lokal → strategi temp-file/cache perlu dirancang.
- **Upload resume** existing mengandalkan temp file di disk; jalur presigned perlu mekanisme sendiri.

## Keputusan yang perlu diambil sebelum/dalam pengerjaan

1. Format source config: `type: s3` terpisah vs `path: s3://...`?
2. Rename/copy untuk S3: copy+delete object, atau disabled?
3. `mkdir`: no-op vs zero-byte marker?
4. Presigned URL untuk upload: presigned PUT per file vs multipart proxy via backend?
5. Fitur apa yang wajib didukung di S3 untuk rilis pertama (minimal: list, download presigned, upload presigned, delete)?

