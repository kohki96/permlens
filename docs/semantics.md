# 権限セマンティクス(実装の説明)

`decide(workspace, scenario, call) -> Decision` は Claude Code の権限エンジンのモデルで、L1(`src/permlens/core/semantics/`)に置かれている。
仕様は SPEC §8、仕様からの変更と実機での確認結果は `docs/DECISIONS.md`。バージョンに依存する値はすべてプロファイル `profiles/claude-code/cc-2026-11.yaml` にあり、
実機で確認できたキーは `confidence: ORACLE` になっている(22 キー)。

## 判定の手順

| 順 | 手順 | 内容 |
| --- | --- | --- |
| S0 | ツールの利用可否 | 名前だけの deny、サブエージェントのツール一覧 |
| S1 | deny | Read の deny は Edit と Write も止める(D-006)。Bash の deny はどんな環境変数の代入の後ろ、`env`・`sudo` などのラッパーの内側、`/usr/bin/x`・`\x`・`'x'` の形でも一致する(D-007、D-032) |
| S1b | 作業ディレクトリ外のブロック | `blockReads/WritesOutsideWorkingDirectories` は bypass でも効く(D-015) |
| S2 | ask | 名前だけの Bash の ask はサンドボックスの自動許可で飛ばされる(D-013) |
| S3 | 重要パスの削除 | ルート、その直下、ホーム、作業ディレクトリとその親 |
| S4 | 保護パスへの書き込み | default・acceptEdits・plan は ASK、auto は CLASSIFIER、dontAsk は DENY、bypass は ALLOW |
| S5 | bypass | ALLOW |
| S6 | allow | Bash は単純コマンドごとに判定。プロセスラッパーと既知の安全な環境変数だけを取り除く。コマンド置換・プロセス置換・サブシェル・ヒアドキュメントを含むものは allow に一致しない(D-011、D-032)。`watch`・`eval`・`find -exec` などは完全一致の allow だけ(D-009、D-038) |
| S7 | モードの既定動作 | 読み取り専用コマンドは作業ディレクトリ内だけ確認なし(D-032)。acceptEdits のファイル操作コマンド。出力リダイレクトは Edit と同じ規則(D-010)。Skill の起動は、スキルが allowed-tools か hooks を持つと確認、それ以外は確認なし(D-048) |
| S8 | サンドボックス | 自動許可。plan、環境変数の前置き、除外コマンドは対象外 |
| S9 | フック | PreToolUse フックがあれば UNKNOWN |
| S10 | 確認できない実行面 | dontAsk とヘッドレスでは ASK が DENY |

## 分類と証人(L3)

allow ルールは SAFE / UNVERIFIED / ESCALATES / INEFFECTIVE に分類される。ワイルドカードのルールは、知識ベース(`kb/commands/`、97 プログラム)のテンプレートから候補コマンドを作り、
`decide` で ALLOW になったものだけを証人にする。Edit ツールで確認なしに書ける場所への書き込みだけの証人は、権限の上乗せとみなさない(D-039)。

## 能力グラフ(L4)

基礎事実(B1〜B6)から、編集→実行(I1)、任意実行の包含(I2・I3)、設定の書き換え(I4)、委譲(I5)、スキル(I6)、MCP(I7)、窃取経路(I8)を不動点まで導出する。
すべての事実は導出木を持ち、単調性(deny を足すと事実が減るか変わらない、allow を足すと増えるか変わらない)を性質ベーステストで確認している。

## 実機との照合

`permlens oracle replay` が、コミットされた記録(`oracle_records/2.1.322/`、1,298 件)と `decide` を照合する。結果は `docs/oracle-report.md`。
