# dev-use-lab

GitHub Actions + Harden-Runner を用いた動的監査の較正・検証用リポジトリ（公開・認証情報および secrets 未登録）。

## 構成

- `tools/repo-audit/`: 静的監査ツール `repo-audit` の固定複製（MIT License、外部依存なし・Node.js 標準モジュールのみ）
- `fixtures/noop-calibration/noop.sh`: 較正実行専用の無害な何もしないスクリプト
- `.github/workflows/dynamic-audit-calibration.yml`: `workflow_dispatch` 専用の 3 ジョブ構成（`stage-and-static` → `detonate` → `report`）
- `.github/workflows/skillspector-compare.yml`: `workflow_dispatch` 専用。NVIDIA SkillSpector v2.14.0 を比べる相手として、ネットワークのない名前空間（`sudo unshare --net`）・権限なしユーザー・`--no-llm`・手元の OSV データで 1 件の固定コミットに対して動かす。走査の前に名前空間で通信できないことを確かめ、できたら走査しない。結果は判定に使わない
- `.github/workflows/malicious-bench-intake.yml`: `workflow_dispatch` 専用・入力なし。論文 arXiv 2602.06547 で悪意ありと確認された 157 件（MaliciousSkillBench の SRC002 書庫、固定コミット・sha256 照合）を、ネットワークのない名前空間・権限なしユーザーで読み、件数だけをログに出す。展開・実行・コミット・artifact の出力はしない

## セキュリティ設計原則

- トリガーは `workflow_dispatch` のみ
- 既定の `permissions` は空（`{}`）
- すべての GitHub Action をコミット SHA で固定
- すべての入力は `env:` 経由で受け取り、正規表現で検証してから使用
- 本物の認証情報・secrets は一切登録しない
