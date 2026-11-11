# permlens

Claude Code の権限設定を「アクセス制御ポリシー」として読み、**確認なしで到達できる操作**を静的に計算して、危険な到達経路を証拠付きで報告する CLI です。

```text
$ cat .claude/settings.json
{"permissions": {"allow": ["Bash(git *)", "Bash(npm test)"]}}
$ permlens scan . --no-user --lang ja
permlens 1.0.1  profile cc-2026-11 (Claude Code >=2.1.302, 判定一致率 100.0% / 1,300 件)
workspace: /repo  [信頼後]  scenarios: session@auto, session@default, session@acceptEdits (+0 subagents, +0 skills)
allow ルール 2 件: SAFE 1 / UNVERIFIED 0 / ESCALATES 1 / INEFFECTIVE 0

CRITICAL PL-P002  allow ルールが危険な操作に到達する  [MODEL]
  主体: session   モード: acceptEdits, auto, default
  Bash(git *) により、session は auto モードで EXEC に確認なしで到達できます。証人: Bash(git bisect run true)
  経路: 1. Bash(git bisect run true) → ALLOW  Bash(git *)  .claude/settings.json:4 [project]
  修正: Replace Bash(git *) with exact rules for the harmless forms, e.g. Bash(git status), Bash(git annotate), ...
  ...
```

## 何をするか

- **実効権限の計算**: メインセッション、各サブエージェント、各スキルについて、モード(default、acceptEdits、auto など)ごとに確認なしで到達できる能力(任意実行、ファイルの読み書き、外部送信、設定の書き換え)を計算します。
- **沈黙しない判定**: すべての allow ルールを SAFE / UNVERIFIED / ESCALATES / INEFFECTIVE のどれかに分類します。安全と示せないものは UNVERIFIED として必ず表に出します。
- **証拠付き**: 検出には、再現できるツール呼び出しの列(証人)、根拠のルールと設定ファイルの行、具体的な修正案が付きます。証人は必ず判定エンジンに通し直して ALLOW を確認しています。
- **組み合わせの検出**: 「ソースを書き換えてからテストを実行する」(編集→実行)、サブエージェント経由の権限の増幅、スキルの事前承認、機密ファイルの読み取りと外部送信の組み合わせ(lethal trifecta)など、ルール単体では見えない経路を能力グラフで見つけます。
- **読み取り専用**: スキャンは対象ファイルを実行せず、MCP サーバーを起動せず、ネットワークに接続しません。

## 主張していること(と、していないこと)

permlens は健全性も完全性も主張しません。主張は次の 2 点だけです。

1. 報告する証人は、permlens のモデル上で実際に確認なしで通る。
2. モデルと実機の一致率は、下記の方法で計測した値である。

### 実機との一致率(`docs/oracle-report.md`)

Docker の中で本物の Claude Code 2.1.322 を動かし(ネットワークなし、スクリプト化したモデル応答)、1,303 件の判定を記録して permlens の判定と比べました。

| 段階 | 有効ケース | 一致率 |
| --- | --- | --- |
| 初回(ドキュメントからのモデル、ハーネスの不具合を含む) | 691 | 91.9% |
| 知識ベース由来・変異別の追加 605 件(事前調整なし) | 605 | 98.3% |
| v1.0.0 の後に追加した Skill の起動 5 件(調整前) | 5 | 20.0% |
| 食い違いをすべて分類し、モデルを実機に合わせた後(同じ記録で再計測) | 1,300 | 100.0% |

最後の値は、同じ記録を見てモデルを直した後の値なので、独立した計測ではありません。実機で確認できた挙動とドキュメントの記述の食い違いは `docs/DECISIONS.md`(D-032、D-038、D-048)にあります。

### 検出の精度(`docs/evaluation.md`)

ラベル付きの設定 129 件(悪性 58、良性 44、境界 27)で計測しました。ラベルは検出ロジックを見ずに攻撃の筋書きから先に書いています。

| 段階 | 適合率(HIGH 以上) | 再現率 | 良性・境界の HIGH 以上 |
| --- | --- | --- | --- |
| 初回 | 92.0% | 90.9% | 10 件 |
| permlens の不具合を直した後(ラベルは未修正) | 91.7% | 98.5% | 0 件 |
| ラベルを 12 件修正した後 | 100.0% | 100.0% | 0 件 |
| Skill の起動の判定を直し(D-048)、ラベル 3 件を修正、設定 1 件を追加した後 | 100.0% | 100.0% | 0 件 |

最後の 2 段階はラベルの一部修正を含みます。修正したラベルとその理由は `docs/evaluation.md` に載せています。allow ルールの UNVERIFIED の割合は 12.1%、ルール 1,000 件のスキャンは 0.4 秒前後でした。

## 使い方

```bash
pip install .                       # Python 3.11 以上。実行時の依存は PyYAML、pathspec、tree-sitter、tree-sitter-bash
permlens scan .                     # 監査(--format text|json|sarif|markdown、--fail-on high)
permlens explain "Bash(git push origin main)" --mode default   # 1 つの呼び出しの判定と根拠
permlens matrix .                   # 主体 × 能力の表
permlens graph . --format mermaid   # 能力グラフと導出経路
permlens diff base/ head/           # 設定変更で新たに到達可能になった能力
```

CI では `--no-user` を付けて、リポジトリの設定だけを解析してください。GitHub Actions 用の `action.yml` があり、SARIF を code scanning に送ります。

## 対象と限界

- 対象は Claude Code(プロファイル `cc-2026-11`、2.1.302 以上)です。権限エンジンが**決定的に**許可する範囲だけを扱い、auto モードの分類器の判断は予測しません(CLASSIFIER と表示します)。
- 解析しないもの: プラグイン由来の設定、`CLAUDE.md`、MCP サーバーやスキル同梱スクリプトの中身、MDM・サーバー配信の管理設定(これらは PL-L002 として報告します)。PowerShell のルールは UNVERIFIED です。
- 確信度: 実機で確認できた判定ステップだけに依存する検出は ORACLE、ドキュメントからの実装に依存するものは MODEL、ヒューリスティックは HEURISTIC と表示します。v1.0 の検出の多くは MODEL です(サブエージェント・スキル・サンドボックスまわりの判定はオラクルで未確認)。

## 文書

- `docs/SPEC.md`(仕様)、`docs/DECISIONS.md`(仕様から外れた判断と実機での確認結果)
- `docs/threat-model.md`、`docs/semantics.md`、`docs/rules/PL-*.md`
- `docs/oracle-report.md`、`docs/evaluation.md`

ライセンス: MIT
