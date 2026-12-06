# agent-offloader

Kubernetes 上に **対話型コーディングエージェント**（Codex CLI / Claude Code / Antigravity）をオフロードするツールです。

## 主な特徴

- **認証情報の非永続化（Zero Credential Persistence）**
  - クライアント PC のローカル OAuth ログイン情報から **短期 `access_token` のみ** を抽出し、`refresh_token` は絶対に送信しません。
  - Pod 内の `offloader-sidecar` が起動時に生成する一時 X25519 鍵ペアで E2E 暗号化（X25519 + AES-256-GCM、セッション ID を AAD にバインド）。Control Plane は平文を見られず、Kubernetes の `Secret` / `ConfigMap` / `PodSpec.env`（etcd）にも一切保存されません。
  - Pod 内ではメモリ限定 `emptyDir (medium: Memory)` 上の `tmpfs` のみに配置し、エージェント終了時・削除時・シャットダウン時にゼロクリア＆削除します。
- **ユーザー間分離（Multi-Tenant Isolation）**
  - OIDC JWT (`iss` + `sub`) からユーザー専用 Namespace (`agent-u-<hash>`) を決定論的に分離。
  - Pod Security Standards `restricted`、`automountServiceAccountToken: false`、他ユーザー Namespace・プライベート CIDR・クラウドメタデータ IP (`169.254.0.0/16`) を遮断する `NetworkPolicy`、`ResourceQuota`、TTL 自動 GC を標準適用。
- **対話型エージェント＆承認操作（`herdr-core` 統合）**
  - Pod 内で `herdr-core` (`hc`) を使って対話型エージェントを起動するため、**PC を閉じても Pod 内で作業が継続** します。
  - 承認が必要な操作（`blocked`）や質問待ち（`idle`）を `offloader list` / `screen` で確認し、`offloader attach`（WebSocket PTY）や `keys` / `send` で承認・追加指示ができます。

## クイックスタート

### 1. OIDC プロバイダ（Pocket ID 等）でログインして使う場合

Pocket ID で Public Client（PKCE 有効、Callback URL: `http://127.0.0.1:8400/callback`）を作成し、CLI からブラウザ（Passkey）でログインします。

```bash
./bin/offloader login \
  --issuer https://id.example.com \
  --client-id <pocket-id-client-id> \
  --server https://offloader.example.com

./bin/offloader run --agent codex "failing test を修正して"
./bin/offloader list
./bin/offloader screen <session-id>
./bin/offloader attach <session-id>   # Ctrl+\ でデタッチ
./bin/offloader diff <session-id>
./bin/offloader pull <session-id>
./bin/offloader rm <session-id>
```

### 2. ローカル開発モード（`--dev-auth`）

```bash
# ビルド & テスト
go test -v ./...
go build -o bin/ ./cmd/...

# Control Plane をローカル開発モードで起動（kubeconfig 使用）
./bin/offloader-server --dev-auth --listen :8080

# クライアントから Codex セッションをオフロード
export OFFLOADER_SERVER=http://127.0.0.1:8080
export OFFLOADER_TOKEN=dev:alice
./bin/offloader run --agent codex "failing test を修正して"
```

## ライセンス

[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE)

