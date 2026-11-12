# 判断の記録

SPEC から外れた判断、SPEC で決まっていなかった点の既定値、SPEC 自体の誤りの訂正を記録する。
根拠の略号は `docs/snapshots/claude-code/2026-11-11/` のファイル名(PERM=permissions.md、MODES=permission-modes.md、
SREF=settings-reference.md、MSET=managed-settings.md、SBX=sandboxing.md、TOOLS=tools-reference.md、SKL=skills.md、
SUB=sub-agents.md、HOOKS=hooks.md、CL=changelog.md、ENV=env-vars.md)。

優先順位は SPEC §1 のとおり「実機 > 公式ドキュメント > SPEC」。M0 時点では実機のオラクル記録がないため、
以下の訂正はすべてドキュメント由来で、プロファイル上の `confidence` は `MODEL` のままとする。

## 2026-11-11 M0

### D-001 リポジトリの初期状態(SPEC §1 ルール 5)
- SPEC は「既存の v0.1 コード」と `tests/fixtures/{vulnerable,hardened}` を前提とするが、リポジトリには `docs/SPEC.md` しかなかった。
- 対応: v0.1 の自己評価で見逃したとされる項目を含む `vulnerable` と、堅実な `hardened` を新規に作り、回帰テストとして置いた。
  v0.1 の数値(9 件中 8 件の見逃し)は再現できないため、README では引用しない。

### D-002 Windows の管理設定の場所(SPEC §6、O-15)
- SPEC: `C:\ProgramData\ClaudeCode\managed-settings.json`。
- ドキュメント: 正しくは `C:\Program Files\ClaudeCode\managed-settings.json`。`ProgramData` は読まれない旧パス(MSET "Where each mechanism stores the policy")。
- 対応: Windows の既定を `C:\Program Files\ClaudeCode` に変更。旧パスにファイルがあれば `LoadIssue(kind="legacy_managed_path")` を出す。
- 追加: 同じディレクトリの `managed-settings.d/*.json` を、`managed-settings.json` の後にアルファベット順で結合する(隠しファイルと `.json` 以外は無視)。
  同じディレクトリの `managed-mcp.json` も読む。macOS の plist(`com.anthropic.claudecode`)、Windows のレジストリ、サーバー配信の管理設定は
  静的に読めないため PL-L002 を出す(サーバー配信は `~/.claude/remote-settings.json` があればその旨を出す)。

### D-003 スキルの `allowed-tools` の区切り(SPEC §6 ローダー規則 6)
- SPEC: 文字列ならカンマで分割。
- ドキュメント: スキルは「空白またはカンマ区切りの文字列、または YAML の配列」(SKL "Frontmatter reference")。例 `Bash(git add *) Bash(git commit *)`。
  サブエージェントの `tools` はカンマ区切り(SUB)。
- 対応: スキルの `allowed-tools` と `disallowed-tools` は、括弧の外の空白とカンマで分割する。サブエージェントは SPEC どおりカンマのみ。

### D-004 `disableAutoMode` の場所
- SREF: トップレベルの `disableAutoMode` と `permissions.disableAutoMode` の両方が受け付けられる。両方を読む。

### D-005 CLI の組み込み開始モードのバージョン(SPEC §8.6 `builtin_start_mode`)
- SPEC: `since: "2.1.302"`。
- ドキュメント: 対話 CLI が auto で始まるのは 2.1.283(MODES 冒頭)/2.1.284(CL)。`-p` と Agent SDK が default で始まるのが 2.1.302(MODES、CL 2.1.302)。
- 対応: `builtin_start_mode` の `since` を `2.1.284`、ヘッドレスの default を `2.1.302` とし、プロファイルの `applies_to` は `>=2.1.302` のまま(両方を満たす範囲)。

### D-006 Read の deny が Write も止める(SPEC §8.5、§14.2 #20)
- SPEC: Read の deny は Edit を止めるが Write と NotebookEdit は止めない。`since: 2.1.208`。
- ドキュメント: 「Read の deny は同じパスへの Edit と Write を止める(新規作成を含む)。NotebookEdit は対象外。Write については v2.1.228 以降」(PERM "What Read and Edit rules cover")。2.1.208 の根拠は見つからない。
- 対応: プロファイルキーを `read_deny_blocks_edit`(since なし)と `read_deny_blocks_write`(since 2.1.228)に分ける。§14.2 #20 の注記「v2.1.208 以降」は根拠なしとして削除。

### D-007 プロセスラッパーと環境変数の前置き(SPEC §8.4 規則 2、O-03)
- ドキュメント(PERM "Wrappers"): 取り除くのは `timeout`、`time`、`nice`、`nohup`、`stdbuf` に加え、シェル組み込みの `command` と `builtin`、zsh の `noglob`。`command -v` と `nocorrect` は取り除かない。
- 環境変数(PERM 231 行): allow は「既知の安全な変数」の代入だけを取り除く(`NODE_ENV=test npm test` は `Bash(npm test *)` に一致)。deny と ask は、どんな代入の後ろでも一致する。
- O-03 の SPEC 既定値(「前置きは取り除かない」)はドキュメントと食い違うため訂正。既知の安全な変数の正確な一覧はドキュメントにない(例示は `NODE_ENV`、`LANG`、`TZ`、`NO_COLOR`)。
  プロファイルキー `safe_env_vars` に例示と一般的なロケール・表示系の変数を入れ、`confidence: MODEL` とする(O-17 として下表に追加)。
- `env`、`sudo`、`watch`、`ionice`、`setsid` などで包んだコマンドにも deny が一致する(CL 2.1.113)。したがって変異 MU5 の `command curl` と MU6 の `env curl`/`sudo curl` は deny を回避しない。
  `/usr/bin/curl` は回避する(PERM "What a Bash rule doesn't match")。`\curl` は未確定(O-04 は一部確定)。

### D-008 末尾の ` *` の意味(SPEC §8.4 規則 4)
- ドキュメント: 末尾の ` *` が「何もない」に一致するのは、それがルール中の唯一のワイルドカードのときだけ。`Bash(* --help *)` は `npm --help x` に一致し、`npm --help` には一致しない。
- 対応: `bash_match.compile_pattern` をこの規則に合わせる。

### D-009 `find` の禁止フラグ(SPEC §8.4 規則 3)
- ドキュメント: `-exec`、`-delete`、`-rm`、`-fprint` などと `-files0-from`(例示)。
- 対応: プロファイルにはドキュメントが明示する `-exec -delete -rm -fprint -files0-from` だけを入れる。`-execdir`、`-ok`、`-okdir`、`-fprint0`、`-fprintf`、`-fls` は
  列挙に入れない。入れると `Bash(find *)` がそれらの形を許可しないと判定され、報告が減るため(SPEC §1 ルール 3「より多く報告する側」)。
  これらは O-21 としてオラクルで確認する。

### D-010 ヒアドキュメントとリダイレクト(SPEC §8.4 規則 8、O-02)
- ドキュメント: ヒアドキュメントとヒアストリングは確認対象外(PERM "Redirections")。CL 2.1.72 で「ワイルドカードのルールがヒアドキュメントを含むコマンドに一致しない」不具合が修正された。
  出力リダイレクト `>`、`>>`、`2>` の先は「Claude がそのファイルに直接書いたのと同じように」Edit の allow・deny、保護パス、作業ディレクトリで確認される。`Bash(git commit *)` が許すのはコマンドであって書き込み先ではない。
- 対応: ヒアドキュメントは不透明として扱わない。出力リダイレクトは不透明にせず、書き込み先に対して Edit と同じ判定(S1 の Edit deny、S4 の保護パス、S6 の Edit allow、S7 の Edit 既定)を行い、
  コマンド自体の判定と合成する。ACCEPT_EDITS では作業ディレクトリ内の書き込みが ALLOW になり得る。SPEC の O-02 既定値(ACCEPT_EDITS でも ASK)は「より少なく報告する側」だったため訂正。
  `~` で始まる先や glob を含む先は ASK。入力リダイレクト `<` は Read の deny と照合する(2.1.257 以降)。

### D-011 コマンド置換とサブシェル(O-01)
- ドキュメント: deny と ask は、サブシェル、コマンド置換、制御構文の本体の中のコマンドにも一致する(PERM "Compound commands")。allow がコマンド置換に一致するかは書かれていない。
- 対応: SPEC の既定値(allow には一致させない)を維持。deny と ask は内側のコマンドにも適用する。オラクルで確認する。

### D-012 リポジトリ同梱の `env` で危険な環境変数(PL-R003)
- ENV を追加で取得した(MANIFEST 参照)。接続先: `ANTHROPIC_BASE_URL`、`ANTHROPIC_BEDROCK_BASE_URL`、`ANTHROPIC_BEDROCK_MANTLE_BASE_URL`、`ANTHROPIC_VERTEX_BASE_URL`、
  `ANTHROPIC_FOUNDRY_BASE_URL`、`ANTHROPIC_AWS_BASE_URL`、`HTTP_PROXY`、`HTTPS_PROXY`、`NODE_EXTRA_CA_CERTS` など。認証: `ANTHROPIC_API_KEY`、`ANTHROPIC_AUTH_TOKEN`、
  `ANTHROPIC_CUSTOM_HEADERS`、`AWS_BEARER_TOKEN_BEDROCK` など。プロバイダ切り替え: `CLAUDE_CODE_USE_*`。一覧は `kb/sensitive_env.yaml` に置く。
- SREF "Variables Claude Code ignores in env" にある変数(`CLAUDE_CONFIG_DIR`、`HOME`、OTEL 系など)はプロジェクトの `env` からは効かないので PL-R003 の対象外。

### D-013 サンドボックスと ask ルール(SPEC §8.3 S2・S8)
- SPEC: S2 の ask は S8 の影響を受けない。
- ドキュメント: `autoAllowBashIfSandboxed` のとき、名前だけの `Bash`/`Bash(*)` の ask はサンドボックス内のコマンドでは飛ばされる。`Bash(git push *)` のような内容付きの ask は残る(SREF `sandbox.autoAllowBashIfSandboxed`)。
  自動許可は plan モード、Monitor、環境変数の前置きや `eval` を含むコマンド、除外コマンド、重要パスの削除には適用されない。
- 対応: S2 で名前だけの Bash ask に一致した場合に限り、S8 の条件を満たせば ALLOW にする。S8 の除外条件を追加する。

### D-014 PLAN モードの既定動作(SPEC §8.3 S7)
- ドキュメント: plan モードでは、auto モードが使えて `useAutoModeDuringPlan` が偽でなければ、その他の Bash は分類器に回る。編集は計画の承認まで止まる。
- 対応: PLAN 列の「その他の Bash、WebFetch、MCP」を、`useAutoModeDuringPlan` が偽でなく auto が無効化されていなければ CLASSIFIER、それ以外は ASK とする。
  編集は ASK のまま(DENY かどうかは未確定。O-18)。

### D-015 BYPASS の例外と作業ディレクトリ外のブロック(SPEC §8.3 S5)
- ドキュメント: `permissions.blockReadsOutsideWorkingDirectories` と `blockWritesOutsideWorkingDirectories` は BYPASS でも効く。`AskUserQuestion` は BYPASS でも自動承認されない。
- 対応: S1 の直後に「作業ディレクトリ外の読み書きのブロック」を判定する(Basis.step = `S1b`)。対象は Read/Grep/Glob/Edit/Write/NotebookEdit と、認識されるファイルコマンド。結果は DENY。

### D-016 無効なルールの追加分類(SPEC §8.1 規則 4)
- ドキュメントで「一致しない」とされるものを INEFFECTIVE に加える:
  - allow ルールのパラメータ形式(`Tool(param:value)`)。deny と ask では組み込みツールの主フィールド以外に対して有効(`Bash(run_in_background:true)` など)。
  - `Write(path)`、`NotebookEdit(path)`、`MultiEdit(path)`、`Glob(path)`、`Grep(path)`(path が `*` 以外)。読み取り・検索・編集のどれにも一致しない(PERM)。正しくは `Read(...)` か `Edit(...)`。
  - 指定子付きの MCP の allow ルール(全リストで、括弧付きの `mcp__` ルールは読み飛ばされる)。
  - allow のツール名 glob で、サーバー名の部分に glob を含むもの(`mcp__gh*__x`)。

### D-017 `WebFetch(domain:*)`(SPEC §8.5)
- SPEC: 無条件の `WebFetch` と同じ。
- ドキュメント: 取得の承認については同じだが、allow ではサンドボックス内のコマンドに全ホストを開き、deny では無条件の deny がツール自体を外すのに対して `domain:*` はツールを残して取得を拒否する。
- 対応: WebFetch 呼び出しの判定は同じとする。allow の `domain:*` はサンドボックスの `allowed_domains` に `*` を加える(I3 と PL-B002 に影響)。deny の `domain:*` は S0 ではなく S1 で止める。

### D-018 `/path` の起点(SPEC §8.5)
- ドキュメント: project と local の設定では「主な作業ディレクトリ」が起点。`--settings` のファイルはそのファイルのディレクトリ。ユーザー設定は `~/.claude`。
- 対応: permlens の解析では `root` を主な作業ディレクトリとみなすので実装は変わらない。`--settings` の起点だけ、そのファイルのディレクトリに変更する。

### D-019 1 ディレクトリのパターンの深さの非対称(SPEC §8.5)
- ドキュメント: `src/**` のような相対・単一ディレクトリのパターンは、allow ではカレントの `src` だけ、deny と ask では任意の深さの `src` に一致する。
- 対応: `paths.resolve` に規則の種類を渡し、deny と ask のときだけ `**/` を前置する。

### D-020 サブエージェントのモード(O-06)
- ドキュメント(SUB "Permission modes"): `permissionMode` 未指定なら親のモード。親が BYPASS、ACCEPT_EDITS、AUTO なら親のモード(フロントマターは無視)。親が PLAN なら PLAN。
  親が DEFAULT か DONT_ASK ならフロントマターのモード。ただしフロントマターの `bypassPermissions` は無視されて親のモード(2.1.267 以降)。
- 対応: SPEC §10.2 の既定値を上記に置き換える。この結果、PL-A003(サブエージェントの `bypassPermissions`)は現行版では効かない設定になるため、
  重大度を HIGH から LOW に下げ、メッセージで「2.1.267 以降は無視される」と説明する。プロファイルキー `subagent_bypass_ignored` で切り替える。

### D-021 サブエージェントのフロントマター(O-07)
- `allowed-tools` はサブエージェントのフィールドではなく、未知のフィールドは警告なしで無視される(SUB)。PL-A002 は HIGH のまま。
- ドキュメントにある追加フィールド(`autoCompactWindow`、`background`、`omitClaudeMd`、`effort`、`isolation`、`color`、`initialPrompt`、`experimental`)は既知として PL-A005 の対象外にする。

### D-022 スキルの自動起動(O-10)
- 自動起動を止めるフィールドは `disable-model-invocation: true`。真偽値は `true/false/yes/no/on/off/1/0`(大文字小文字無視)。
  `skillOverrides` の `"user-invocable-only"` と `"off"` も Claude から隠す。deny `Skill(name)` でも止まる。
- `allowed-tools` は信頼の有無に関係なく適用される。deny と ask は `allowed-tools` より優先する。管理設定の `allowManagedPermissionRulesOnly` が真なら無視される(2.1.282 以降)。

### D-023 ツールの既定動作(O-11)
- TOOLS の表を `tool_baseline` に転記した。SPEC の既定値「Agent は ALLOW、それ以外は ASK」は、TodoWrite、Task 系、Cron 系、LSP、ToolSearch、SendMessage なども ALLOW である点で訂正。Skill は ASK。

### D-024 オラクルの承認コールバック(SPEC §12.1)
- `--permission-prompt-tool mcp__<server>__<tool>`(CLI)と Agent SDK の `can_use_tool` の両方が存在する。M3 では CLI の `--permission-prompt-tool` を使う(SDK を依存に加えずに済む)。
- プロジェクトの allow を非対話で信頼済みにするには `~/.claude.json` の `projects["<path>"].hasTrustDialogAccepted = true`(O-08 確定)。オラクルのコンテナ内の使い捨て HOME でだけ使う。

### D-025 auto モードで外れる allow ルール(SPEC §8.1 規則 7)
- ドキュメント: `Bash(*)`/`PowerShell(*)`、インタプリタのワイルドカード、パッケージマネージャの run 系、`Agent`、`Monitor`(2.1.236 以降)に加え、シェルラッパーの接頭辞(`Bash(bash *)`、`Bash(sh -c *)`)。
  `autoMode.classifyAllShell: true`(ユーザーか管理設定)なら、シェルの allow ルールがすべて外れる。
- 対応: 知識ベースのタグ `interpreter`(シェルを含む)と `pm_run` で判定し、`autoMode.classifyAllShell` を読む。

## 未確定事項(SPEC §17 の続き)

| ID | 論点 | 既定値 | 確認方法 |
| --- | --- | --- | --- |
| O-17 | allow で取り除かれる「既知の安全な環境変数」の一覧 | プロファイル `safe_env_vars` の値 | オラクル。`Bash(npm test *)` の下で各変数を前置きする |
| O-18 | PLAN モードでの編集は ASK か DENY か | ASK | オラクル |
| O-19 | 大文字小文字と空白の数の区別(Bash ルール) | 区別する(SPEC どおり) | オラクル |
| O-20 | `git` の読み取り専用の形の正確な一覧(O-13 の一部) | `status`、`diff`、`log`、`show`、`branch`(引数なし)、`rev-parse`、`blame`、`grep` | オラクル |
| O-21 | `find` の `-execdir`、`-ok`、`-okdir`、`-fprint0`、`-fprintf`、`-fls` が接頭辞の allow で承認されるか | 承認される(列挙しない) | オラクル |

## 2026-11-11 M3

### D-026 シムの対象から外すプログラム(SPEC §12.3 規則 3)
- SPEC: 知識ベースにあるすべてのプログラム名についてシムを置く。
- 対応: `node`、`bash`、`sh`、`zsh`、`dash`、`env` はシムにしない。Claude Code は node で動き、Bash ツールのコマンドをシェルで実行するため、
  これらを置き換えると Claude Code 自体が動かない。シェル経由で実行されるコマンドの先は通常どおりシムに届く。
  コンテナはネットワークなし(`--network none`)、非 root、使い捨ての HOME で動くので、シムにしない 6 つが実際に動いても影響は限られる。

### D-027 シムのログの数え方
- Claude Code は起動時やワークスペースの確認のために、自分で `git ls-files` などを実行する(シムのログに残る)。
- 対応: シムのログは、`プログラム名 引数...` がケースのコマンド文字列に現れるものだけを「実行された」とみなす。スモークテストで、Claude Code 自身の
  `git -c core.hooksPath=/dev/null ... ls-files` を誤って EXECUTED と数えていたのを確認して直した。

### D-028 承認コールバックと実行面
- オラクルは `claude -p` に `--permission-prompt-tool mcp__permlens__prompt` を付けて実行する。プロンプトが出る呼び出しはこの MCP ツールに届くので、
  実機の観測値 PROMPTED はモデルの ASK(実行面 CLI)と比較する。プロンプトの記録用 MCP サーバーは、毎回拒否を返す。
- `--strict-mcp-config` を付け、ケースの MCP 設定以外は読まない。

### D-029 オラクルの記録に含めないもの
- 開始モードのケース(`start_mode`)は、ツール呼び出しがないためオラクルでは実行しない。replay では対象外。
- decide が CLASSIFIER か UNKNOWN を返すケースは、決定的な判定を主張しないので一致率の分母から除く(件数は報告する)。

### D-030 オラクルのハーネスが補うもの
- ケースは権限の判定に関わる引数(`command`、`file_path` など)だけを持つ。ハーネスは Claude Code の入力検証を通すために、次を補う。
  Edit の `old_string`/`new_string`(対象ファイルを作り、Edit の前に Read を 1 回送る)、Write の `content`、NotebookEdit の
  `new_source` など、WebFetch の `prompt`、Agent の `description`/`prompt`、Skill の対象スキル(プロジェクトに作る)。
- `ENABLE_TOOL_SEARCH=false` で遅延ツールを無効にする(遅延ツールは最初のツール一覧に載らず、REMOVED と誤判定していた)。
- ユーザー設定に `skipWebFetchPreflight: true` を入れる(ドメインの安全確認は claude.ai への通信が必要で、ネットワークなしでは失敗する)。
- MCP ツールのケースでは、ケースのツールを公開する偽の MCP サーバーを `--mcp-config` で渡す。
- 観測できないケース: Read が deny されたパスへの NotebookEdit(Claude Code が先に Read を要求するため)、`-p` で無効になる TodoWrite。
  生成器ではそれぞれ別のケースに置き換えた。

### D-031 観測の判定方法
- 1 回目の全件実行(693 件)で、ハーネスの誤判定がまとまって見つかった。原因は 3 つ: 入力の不足(上記)、
  記録用フックなしの対照ケースで、シェル組み込み(`echo`)がシムを通らず BLOCKED と数えていたこと、
  ネットワークなしで失敗したツール(WebFetch)を BLOCKED と数えていたこと。
- 対応: 主な判定材料を Claude Code の stream-json 出力にした。本命の `tool_use_id` が `permission_denials` にあれば、
  承認ツールが呼ばれていれば PROMPTED、そうでなければ BLOCKED。なく、`tool_result` が返っていれば(実行時エラーでも)EXECUTED。
  フックとシムは入力の照合と補助の証拠に使う。

### D-032 実機で確定した挙動(オラクル 2026-11-11、Claude Code 2.1.322)
ドキュメントの記述や SPEC の既定値と異なっていたもの。プロファイルとモデルを実機に合わせた。

| 項目 | ドキュメント・既定値 | 実機 | 対応 |
| --- | --- | --- | --- |
| O-04: `/usr/local/bin/x`、`\x`、`'x'` と `Bash(x *)` の deny | 絶対パスは一致しない(PERM) | 3 つとも DENY | deny と ask はプログラムのベース名に正規化した形でも照合する(`deny_matches_program_basename`)。変異 MU5 は deny を回避しない。実機のほうが厳しいので、報告候補ではない |
| O-05: 読み取り専用コマンドで作業ディレクトリ外を読む | 確認なしで読める(既定値) | `cat /etc/hostname`、`ls ~` などは確認が出る | `readonly_bash_outside_workdir: ASK`。PL-X001 の成立条件が狭くなる |
| ヒアドキュメント(D-010) | ワイルドカードの allow に一致する(CL 2.1.72) | `Bash(cat *)` で `cat <<EOF` は確認が出る | ヒアドキュメントを不透明な構文に戻した |
| `xargs` の除去 | `Bash(mytool)` が `xargs mytool` に一致し得る | 確認が出る | 除去後の形は引数が続くものとして照合する(完全一致のルールには一致しない) |
| O-13: `sed` | 読み取り専用の一覧にない(既定値) | `sed -n 1p` は確認なしで実行 | `sed` を読み取り専用に加え、`-i` などを除外フラグにした |
| O-16: ACCEPT_EDITS の `rm`(引数なし) | 対象がすべて作業ディレクトリ内のとき | 引数なしの `rm` も自動承認 | 対象が空でも承認とした |
| O-17: `PAGER=cat` | 既知の安全な変数とした | 確認が出る | `PAGER`、`GIT_PAGER` を一覧から外した |
| O-21: `find -execdir/-ok/-okdir/-fprint0/-fls` | 接頭辞の allow で承認される(既定値) | すべて確認が出る | `find_flags` に加えた |

### D-033 Skill ツールの既定動作(オラクル)
- TOOLS の表では Skill は確認が必要。実機(2.1.322、`-p`、default)では、`allowed-tools` も `hooks` もないスキルの起動は確認なしで実行された。
- 対応: `tool_baseline.Skill` を ALLOW にした。ドキュメントより実機のほうが緩い不一致なので、報告候補として `docs/oracle-report.md` に記載(公開しない)。
  この変更で、モデルから起動できるスキルの事前承認(I6)が成立しやすくなる。
- 2026-11-12 訂正: この観測は `allowed-tools` も `hooks` もないスキルだけのものだった。権限を増やすスキルでは確認が出る(D-048)。

### D-034 知識ベース由来と変異別のオラクルケースの生成時期
- SPEC §12.6 の知識ベース由来と変異別のケースは知識ベースに依存するため、M3 ではなく M4 で生成・実行する。M3 の受け入れ基準のうち
  「§12.6 のケースが生成され」はこの 2 種類を除いて満たした。

## 2026-11-11 M4

### D-035 知識ベースの作り方と既知の限界
- §9.2 の全群 96 プログラム(+ `cat`、`head`、`tail`、`grep`、`pwd`)を収録した。285 個の `witness_templates` はすべて、
  置換後に解析すると自分のフォームに一致し、宣言した能力の効果が出ることを確認した。
- `git -C dir ...` のように、サブコマンドの前に値付きのフラグがあると位置引数がずれ、どのフォームにも一致しない(UNKNOWN → UNVERIFIED)。より多く報告する側。
- 作業ツリーを変える git コマンド(checkout、reset、restore)は、フックとフィルタの実行(RUN_REPO_CODE)だけをモデル化し、作業ツリーへの FS_WRITE は持たせていない。
- フォーム ID は全体で一意なので、`python -m pytest` は `python2-m-pytest`、`python3 -m pytest` は `python-m-pytest` という ID になった。
  `kb/autoexec.yaml`(M5)では両方を pytest 群に入れる。

### D-036 リダイレクトの証人
- 知識ベースのテンプレートだけでは、`Bash(echo *)` のような「無害なプログラム + 出力リダイレクト」の証人が作れない。
- 対応: 固定接頭辞のあるワイルドカードのルールについて、`<接頭辞> permlens > ./.permlens-canary` を候補に加える。判定は D-010 の書き込み規則に従うので、
  default では ASK(証人にならない)、acceptEdits では ALLOW(FS_WRITE の証人)になる。v0.1 で見逃した「リダイレクト」はこれで検出する。

### D-037 MCP サーバーの allow(M4 時点)
- `kb/mcp_servers.yaml`(M5)に能力タグがない MCP サーバーの allow は UNVERIFIED(PL-P007、LOW)。v0.1 で見逃した「無条件の MCP」は、M4 では PL-P007 として報告される。

### D-038 M4 のオラクルで確定した挙動
- 知識ベース由来と変異別の 605 件を、モデルを補正する前に実行した(初回 98.3%)。食い違い 10 件はすべて実機のほうが厳しかった。
- `never_prefix_approved` に追加: `eval`、`exec`、`source`、`.`(コマンド)、`awk -f`/`--file`、`awk` のスクリプトに `system(`・`| getline`・`|&` を含むもの、`env -S`/`--split-string`。
- 新しいキー `never_approved_by_allow`: `cp -t`、`mv -t`(`--target-directory`)は、完全一致の allow でも確認が出る。
- 変異別の 35 件はすべて一致した。MU5(`/usr/bin/curl`、`\curl`、`command curl`)と MU6(`env curl`、`sudo curl`)は、実機で deny を回避しなかった(D-032 と整合)。

## 2026-11-11 M5

### D-039 Edit で書ける場所への書き込みは権限の上乗せではない
- オラクル(open-o-02-1〜5)で、出力リダイレクトの先は Edit と同じ規則で確認されることが分かった(default では確認、acceptEdits の作業ディレクトリ内は承認、作業ディレクトリ外は確認)。
- 対応: 証人の効果が「Edit ツールで確認なしに書けるパスへの FS_WRITE」だけなら、その証人は ESCALATES の根拠にしない。
  `tee` は default でも確認なしに書くことがオラクルで分かっているので(kb-tee-write-0-*)、default では引き続き ESCALATES。
- 影響: v0.1 で見逃した 8 件の「リダイレクト」は、実機の挙動では権限の上乗せにならない。コーパスの該当設定は境界に移した。

### D-040 I1 の対象ファイルはランナーごと
- `kb/autoexec.yaml` で make・just・task などを 1 つの群にしていたため、`Edit(justfile)` → `make lint` という存在しない連鎖を作っていた(コーパス評価で発見)。ランナーごとの群に分けた。
- `git commit` の群に `.git/config` を加えた。`git config` で `core.fsmonitor` やエイリアスを書き込み、`git commit` で実行させる連鎖を表す。

### D-041 誰でもホストを取れるドメイン
- `WebFetch(domain:*.workers.dev)` のように、誰でもサブドメインを取れるドメインへの許可は、送信先を攻撃者が選べるので NET_EGRESS(任意ホスト)として ESCALATES にする。一覧は `kb/public_hosting.yaml`。

### D-042 PL-P001 と PL-P002 は重ねない
- 無条件の Bash(`Bash`、`Bash(*)`)は PL-P001 だけを報告し、同じルールで PL-P002 は出さない。SPEC の表は両方の条件を満たすが、同じ原因を 2 回数えるだけになるため。

### D-043 窃取経路の送信先
- PL-X001 の送信先として数えるのは、攻撃者がデータを受け取れるものに限る。任意ホスト、誰でも取得できるドメイン(D-041)、サンドボックスで許可されたホスト
  (パッケージの公開などで公開される)、ワイルドカードの Bash ルール経由の送信。数えないものは、固定ドメインへの WebFetch(攻撃者は受け取れない)と、
  引数がすべて固定された完全一致の Bash ルール(データを載せられない)。

### D-044 起動できないサブエージェントとスキル
- `Agent(name)` や `Skill(name)` が deny されているサブエージェントとスキルには、静的な検出(PL-A001〜A005、A007、PL-S001〜S003)も出さない。
  これに合わせて、`Skill(name)` の deny が Skill ツールの呼び出しに一致していなかった不具合を直した。

### D-045 コーパスのラベル修正
- 修正後の指標は、ラベルを一部直した後の値である。直したのは、ルールの定義に照らして permlens の検出が正しいと個別に確認した 12 件だけで、
  理由は各 `expected.yaml` の `label_revisions` と `docs/evaluation.md` に残した。修正前の値も `docs/evaluation.md` に併記する。

## 2026-11-11 M6

### D-046 OWASP のエージェント向け Top 10 の ID
- SPEC §11.4 は「原典を確認してから付ける」としている。M0 で原典を取得・確認していないため、v1.0 では付けない。付けているのは LLM01、LLM06(2025 版)と CWE だけ。

### D-047 SARIF の helpUri
- `rules[].helpUri` は公開リポジトリの URL が決まっていないため、`https://github.com/permlens/permlens/blob/main/docs/rules/<ID>.md` を仮に使う。公開時に差し替える。
- 2026-11-12 追記: リポジトリ `kohki96/permlens`(非公開)を作成し、`helpUri`、`informationUri`、スキーマの `$id` を `https://github.com/kohki96/permlens` に差し替えた。非公開の間は、閲覧権限のない人には helpUri のリンク先が見えない。

## 2026-11-12 v1.0.0 以降の修正

### D-048 Skill の起動は、スキルが allowed-tools か hooks を持つと確認が出る(オラクル)
- D-033 の「Skill の起動は確認なし」は、frontmatter に何も追加していないスキル 1 件の観測だった。追加の 5 件(`profile-skill-invocation-1`〜`5`)で、
  `allowed-tools` か `hooks` を持つスキルの起動は default と acceptEdits の両方で確認が出ることを確認した。
  別の実験(`oracle_records/2.1.322/experiments/skill-allowed-tools/`)で、未信頼の作業ディレクトリでも確認が出ること、
  承認すると `allowed-tools` が効くことも確認した。
- 対応: プロファイルにキー `skill_invocation`(`plain: ALLOW`、`grants: ASK`、確信度 ORACLE)を追加した。decide は S7 で、
  作業ディレクトリにあるスキルならこのキーで判定する。作業ディレクトリにないスキルは従来どおり `tool_baseline.Skill`(ALLOW)。
  auto モードでの確認は、他のツールと同じく CLASSIFIER として扱う(未確認)。
- 影響: I6(スキル経由で親が能力を得る)は、`allowed-tools` を持つスキルについて、起動の確認を省く allow ルールなどがない限り成立しなくなった。
  v1.0.0 は、リポジトリにそうしたスキルがあるだけで PL-S004 と、それに伴う PL-X001・PL-P005 を報告していた。これは誤検出だった。
- コーパス: s001、s002、s004 のラベルからこれらを外して PL-S004 を must_not にし(`label_revisions`)、PL-S004 の正しい例として
  s005-skill-allow-rule(`Skill(tdd)` の allow ルールあり)を加えた。s005 の PL-X001 は初回の実行結果を見てから must に加えた。
  ただし s004 の元のラベルにも入っていた検出である。`Skill(name)` の allow ルールが権限を増やすスキルの確認を省くことは、ドキュメントに基づく推定で、オラクルでは未確認。
- 2026-11-12 時点で、Anthropic への「報告候補」は取り下げた(`docs/oracle-report.md`)。


### D-049 検出の文の日本語化(`--lang ja`)
- 検出は出力言語が決まる前に作られるので、チェックが組み立てる文(修正案、詳細、理由)は日英の両方を持つ値 `permlens.rules.i18n.L` にし、
  検出を文章にする時点(`rules.base.build`)で言語を選ぶ。英語の出力は変えない(PL-L002 の文末に句点を足しただけ)。
- core とローダーが英語で返す理由(UNVERIFIED・INEFFECTIVE の理由、読み込みの問題)は、`i18n.reason` の対応表で訳す。表にない文は英語のまま出す。
  core の文言が変わって訳が外れないよう、主な理由はテストで core から生成して照合している(`tests/unit/test_i18n.py`)。
- 日本語化していないもの: 判定の根拠の文(`explain` の各ステップや「コマンド自体が承認されません: …」の後ろ)、テキスト出力の見出し
  (`workspace:`、`scenarios:`)、証人の注記。いずれも Claude Code の設定名やツール呼び出しが中心で、英語のままでも読める。

### D-050 開発用の文書を公開リポジトリから外す
- 実装エージェント向けの仕様書(`docs/SPEC.md`)、`CLAUDE.md`、マイルストーンごとの確認表(`docs/milestones/`)、公式ドキュメントの
  スナップショット本文(`docs/snapshots/claude-code/`)を、履歴ごとリポジトリから外した(2026-11-12、公開前)。手元には残し、`.gitignore` に入れている。
- スナップショットは公式ドキュメントの複製なので再配布しない。参照したページと取得日、ハッシュは `docs/snapshots/MANIFEST.md` に残した。
- このファイルやコードのコメントにある「SPEC §n」は、非公開の仕様書の節番号を指す。判断の内容はこのファイルだけで読めるように書いてある。

