# permlens

[![ci](https://github.com/kohki96/permlens/actions/workflows/ci.yml/badge.svg)](https://github.com/kohki96/permlens/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/kohki96/permlens)](https://github.com/kohki96/permlens/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

Claude Code の権限設定を「アクセス制御ポリシー」として読み、**確認なしで到達できる操作**を静的に計算して、危険な到達経路を証拠付きで報告する CLI です。

![permlens demo](docs/demo.gif)

```text
$ cat .claude/settings.json
{"permissions": {"allow": ["Bash(git *)", "Bash(npm test)"]}}
$ permlens scan . --no-user --lang ja
permlens 1.1.0  profile cc-2026-11 (Claude Code >=2.1.302, 判定一致率 100.0% / 1,300 件)
workspace: /repo  [信頼後]  scenarios: session@auto, session@default, session@acceptEdits (+0 subagents, +0 skills)
allow ルール 2 件: SAFE 1 / UNVERIFIED 0 / ESCALATES 1 / INEFFECTIVE 0

CRITICAL PL-P002  allow ルールが危険な操作に到達する  [MODEL]
  主体: session   モード: acceptEdits, auto, default
  Bash(git *) により、session は auto モードで EXEC に確認なしで到達できます。証人: Bash(git bisect run true)
  経路: 1. Bash(git bisect run true) → ALLOW  Bash(git *)  .claude/settings.json:4 [project]
  修正: Bash(git *) を、無害な形式だけの完全一致のルールに置き換える(例: Bash(git status)、Bash(git annotate)、...)。
  ...
```

## 何をするか

- **実効権限の計算**: メインセッション、各サブエージェント、各スキルについて、モード(default、acceptEdits、auto など)ごとに確認なしで到達できる能力(任意実行、ファイルの読み書き、外部送信、設定の書き換え)を計算します。
- **沈黙しない判定**: すべての allow ルールを SAFE / UNVERIFIED / ESCALATES / INEFFECTIVE のどれかに分類します。安全と示せないものは UNVERIFIED として必ず表に出します。
- **証拠付き**: 検出には、再現できるツール呼び出しの列(証人)、根拠のルールと設定ファイルの行、具体的な修正案が付きます。証人は必ず判定エンジンに通し直して ALLOW を確認しています。
- **組み合わせの検出**: 「ソースを書き換えてからテストを実行する」(編集→実行)、サブエージェント経由の権限の増幅、スキルの事前承認、機密ファイルの読み取りと外部送信の組み合わせ(lethal trifecta)など、ルール単体では見えない経路を能力グラフで見つけます。
- **読み取り専用**: スキャンは対象ファイルを実行せず、MCP サーバーを起動せず、ネットワークに接続しません。

## permlens 自体は安全か

セキュリティツールは、それ自体を信頼できるかが最初に問われます。permlens が触るものは次のとおりです。

- **読むだけ**: `scan`、`explain`、`matrix`、`graph`、`diff` が読むのは Claude Code の設定だけです(プロジェクトの `.claude/` と `.mcp.json`、`~/.claude/`(`--no-user` で読まない)、OS の管理設定ディレクトリ)。書き込むのは `--output` と `--write-baseline` で指定したファイルだけです。
- **何も送らない**: ネットワークに接続せず、テレメトリも更新確認もありません。`permlens.oracle` 以外のソースは、通信やプロセス起動のモジュール(`socket`、`urllib`、`http`、`subprocess` など)を import していません。`grep` で確かめられます。
- **何も実行しない**: フック、スキルのスクリプト、MCP サーバー、解析対象リポジトリの中身を実行しません。ルール中のシェルコマンドは tree-sitter で構文解析するだけです。
- **唯一の例外は明示的なオプトイン**: 実機の判定を記録する `permlens oracle run` だけが Claude Code を実行します。これは `PERMLENS_ORACLE_SANDBOXED=1`(同梱の Docker イメージの中でだけ設定される。`--network none`、非 root、使い捨ての HOME)と明示的な確認フラグの両方がないと起動を拒否します。通常の利用では不要で、`permlens oracle replay` はコミット済みの記録を読むだけです。
- **実行時の依存は 4 つ**: PyYAML、pathspec、tree-sitter、tree-sitter-bash。`uv.lock` で固定し、pip-audit で確認しています。

## 脅威モデル(要約)

permlens は「権限エンジンが確認なしで通す範囲の中で、モデルは攻撃者に最も都合のよい操作を選び得る」という最悪ケースを前提に、その範囲の広さを測ります。全文は `docs/threat-model.md` にあります。

| 攻撃者 | できること | できないこと |
| --- | --- | --- |
| 間接プロンプトインジェクション | エージェントが読む内容(コード、Issue、Web、MCP の結果)でモデルの選択を操る | 権限の判定を変える。確認ダイアログを承認する |
| リポジトリ同梱設定の作成者 | `.claude/settings.json`、エージェント、スキル、`.mcp.json` をコミットする | ユーザー設定・管理設定を書き換える。信頼ダイアログを承認する |
| 善意の設定ミス | 意図より広い許可、効いていない制限 | — |

守る資産は、開発者のマシン上の認証情報(`~/.ssh`、`~/.aws`、`.env` など)、任意コード実行の権限、ネットワーク到達性、リポジトリと CI の完全性、Claude Code 自身の設定です。Claude Code 本体の脆弱性、モデルの脱獄、悪意あるユーザー本人、MCP サーバーやスキル同梱スクリプトの内部、auto モードの分類器の判断は対象外です。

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

## インストール

```bash
pip install "git+https://github.com/kohki96/permlens.git@v1.1.0"   # Python 3.11 以上
# またはクローンして
git clone https://github.com/kohki96/permlens.git && cd permlens && pip install .
```

## 使い方

```bash
permlens scan .                     # 監査(--format text|json|sarif|markdown、--fail-on high、--lang ja)
permlens explain "Bash(git push origin main)" --mode default   # 1 つの呼び出しの判定と根拠
permlens matrix .                   # 主体 × 能力の表
permlens graph . --format mermaid   # 能力グラフと導出経路
permlens diff base/ head/           # 設定変更で新たに到達可能になった能力
```

CI では `--no-user` を付けて、リポジトリの設定だけを解析してください。

### GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write   # SARIF を code scanning に送るため
steps:
  - uses: actions/checkout@v7
  - uses: kohki96/permlens@v1.1.0
    with:
      fail-on: high          # info|low|medium|high|critical
      # base-ref: origin/main  # PR で新たに到達可能になった能力もジョブのサマリーに出す
```

## 対象と限界

- 対象は Claude Code(プロファイル `cc-2026-11`、2.1.302 以上)です。権限エンジンが**決定的に**許可する範囲だけを扱い、auto モードの分類器の判断は予測しません(CLASSIFIER と表示します)。
- 解析しないもの: プラグイン由来の設定、`CLAUDE.md`、MCP サーバーやスキル同梱スクリプトの中身、MDM・サーバー配信の管理設定(これらは PL-L002 として報告します)。PowerShell のルールは UNVERIFIED です。
- 確信度: 実機で確認できた判定ステップだけに依存する検出は ORACLE、ドキュメントからの実装に依存するものは MODEL、ヒューリスティックは HEURISTIC と表示します。v1.0 の検出の多くは MODEL です(サブエージェント・スキル・サンドボックスまわりの判定はオラクルで未確認)。

## 作り方(AI の使い方)

permlens は AI コーディングエージェント(Claude Code)を大きく使って作りました。役割分担と、AI が書いた解析を鵜呑みにしないための確認の仕組みは次のとおりです。

- **人間**: 仕様(権限エンジンの意味論、脅威モデル、検出ルールの一覧、マイルストーンごとの受け入れ基準)、設計判断、各マイルストーンのレビュー。
- **AI エージェント**: 仕様に従った実装、テスト、知識ベースの大部分。関わったコミットには `Co-Authored-By` を付けています。
- **モデルもエージェントも信用しない確認**: 判定エンジンをサンドボックス内の本物の Claude Code と突き合わせる(オラクル、1,303 件)。評価用のラベルは、permlens を一度も実行していない別のエージェントが攻撃の筋書きから書く。食い違いと、ドキュメントと実機の挙動が違った点は、すべて対応とともに `docs/DECISIONS.md` に記録する。

## 文書

- `docs/DECISIONS.md`(設計上の判断と実機での確認結果)
- `docs/threat-model.md`、`docs/semantics.md`、`docs/rules/PL-*.md`
- `docs/oracle-report.md`、`docs/evaluation.md`

ライセンス: MIT
