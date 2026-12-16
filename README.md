# dev-use-lab

GitHub Actions + Harden-Runner を用いた動的監査の較正・検証用リポジトリ（公開・認証情報および secrets 未登録）。

## 構成

- `tools/repo-audit/`: 静的監査ツール `repo-audit` の固定複製（MIT License、外部依存なし・Node.js 標準モジュールのみ）
- `fixtures/noop-calibration/noop.sh`: 較正実行専用の無害な何もしないスクリプト
- `.github/workflows/dynamic-audit-calibration.yml`: `workflow_dispatch` 専用の 3 ジョブ構成（`stage-and-static` → `detonate` → `report`）

## セキュリティ設計原則

- トリガーは `workflow_dispatch` のみ
- 既定の `permissions` は空（`{}`）
- すべての GitHub Action をコミット SHA で固定
- すべての入力は `env:` 経由で受け取り、正規表現で検証してから使用
- 本物の認証情報・secrets は一切登録しない
