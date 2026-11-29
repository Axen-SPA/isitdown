# IsItDown

[![CI](https://github.com/Axen-SPA/isitdown/actions/workflows/ci.yml/badge.svg)](https://github.com/Axen-SPA/isitdown/actions/workflows/ci.yml)

[English](README.md) · **日本語**

公開サイト: [isitdown.axen.jp](https://isitdown.axen.jp/)

どんなサイトでも、今すぐ診断できます。

IsItDown は、無料・アカウント不要で使える Web サイト診断サービスです。DNS、HTTP、TLS 証明書、リダイレクトをまとめて確認し、結果を数秒で返します。診断エンジンと API は Apache License 2.0 でオープンソースとして公開されています。

アカウントもデータベースもなく、URL を保存しません。診断はすべて都度実行されます。

## できること

- DNS の A / AAAA レコード
- HTTP ステータスコード、接続時間、レスポンス時間
- TLS 証明書の有効期限、発行者、ホスト名の一致、残り日数
- リダイレクトのチェーン、回数、ループ検出
- 総合ステータス: `HEALTHY`、`DEGRADED`、`DOWN`、`UNKNOWN`
- OpenAPI 3.x で記述された JSON API

## API

```http
POST /api/v1/check
Content-Type: application/json

{"url": "https://example.com"}
```

`example.com` のようにホスト名だけでも指定でき、その場合は HTTPS が使われます。

レスポンス例:

```json
{
  "id": "chk_9889db822bb9f7bb",
  "url": "https://example.com",
  "status": "HEALTHY",
  "checked_at": "2026-11-29T08:08:40Z",
  "duration_ms": 148,
  "checks": {
    "dns": {
      "status": "success",
      "records": { "A": ["172.66.147.243", "104.20.23.154"], "AAAA": [] },
      "duration_ms": 25
    },
    "http": {
      "status": "success",
      "status_code": 200,
      "response_time_ms": 102,
      "connect_ms": 6
    },
    "ssl": {
      "status": "valid",
      "valid": true,
      "expires_at": "2027-02-22T23:53:08Z",
      "days_remaining": 85,
      "hostname_valid": true
    },
    "redirect": {
      "status": "success",
      "count": 0,
      "final_url": "https://example.com"
    }
  }
}
```

`GET /api/v1/health` はサービスのバージョンを返します。

完全な仕様は [`docs/openapi.yaml`](docs/openapi.yaml) を参照してください。

## セキュリティ

IsItDown はユーザーが指定した URL に接続するため、SSRF 対策を設計の中心に置いています。

- 許可するスキームは `http` と `https` のみ、ポートは 80 / 443 のみ
- 認証情報を含む URL は拒否
- ホスト名を解決し、解決されたすべての IP を検証
- プライベート、ループバック、リンクローカル、マルチキャスト、CGNAT、ドキュメント用、クラウドメタデータの各アドレス範囲をブロック
- ホスト名を再解決せず、検証済み IP に直接接続
- TLS では元のホスト名を `ServerName` として保持し、証明書検証を無効化しない
- リダイレクトは最大 5 ホップまで、毎回再検証
- レスポンスボディは 1 MB まで
- 各チェックにタイムアウトを設定し、リクエスト全体の上限は 15 秒

共通のアドレス検証は [`engine/security`](engine/security/security.go) にあります。

## 開発

Go 1.23 以降が必要です。

```powershell
go vet ./...
go test ./...
go run ./cmd/server
```

API は既定で `:8080` で待ち受けます。変更する場合は `PORT` を設定してください。

```powershell
curl.exe http://127.0.0.1:8080/api/v1/health
```

別オリジンのブラウザから利用するクライアントは `api/handler.go` の CORS 許可リストに追加してください。公式 Web UI は同じオリジンで API を配信します。

## Docker

```powershell
docker build -f api/Dockerfile -t isitdown-api .
docker run --rm -p 8080:8080 isitdown-api
```

## デプロイ

API は単一の Go バイナリ、またはコンテナイメージです。これらを動かせるプラットフォームであればどこでも実行できます。フロントエンドは別に配信し、API のエンドポイントを向けてください。データベースや永続ストレージは必要ありません。フロントエンドを別ドメインで配信する場合は、そのオリジンを CORS 許可リストに追加してください。

## リポジトリ構成

```text
api/                 HTTP ハンドラと CORS ルール
cmd/server/          スタンドアロン API サーバー
cmd/netlify-adapter/ 公式 Web UI 用のサーバーレスアダプタ
engine/dns/          DNS 解決とアドレス検証
engine/http/         IP 固定による HTTP チェック
engine/ssl/          TLS 証明書の確認
engine/redirect/     リダイレクトチェーンの確認
engine/security/     SSRF 対策の共通ルール
docs/                OpenAPI 仕様
```

## レート制限

公開 API は IP アドレスごとに 1 分あたり 10 リクエストまでです。自分で運用する場合は、リバースプロキシやサーバーレス基盤側で制限を追加できます。

## コントリビューションとセキュリティ報告

開発ガイドラインは [`CONTRIBUTING.md`](CONTRIBUTING.md)、脆弱性の非公開報告方法は [`SECURITY.md`](SECURITY.md) を参照してください。

## ライセンス

Apache License 2.0。詳細は [`LICENSE`](LICENSE) を参照してください。
