# オラクル照合レポート

生成日: 2026-11-12  
対象の Claude Code: 2.1.322

| 指標 | 値 |
| --- | --- |
| 記録の件数 | 1303 |
| 有効なケース | 1300 |
| 無効(INVALID、または decide が CLASSIFIER/UNKNOWN) | 3 |
| 一致率(全体) | 100.0%(1300/1300) |
| 一致率(core) | 100.0%(38/38) |

## プロファイルキー別

| キー | 一致 / 有効 |
| --- | --- |
| `accept_edits_commands` | 5 / 5 |
| `bare_xargs_stripped` | 5 / 5 |
| `critical_paths` | 5 / 5 |
| `deny_sees_through_exec_wrappers` | 5 / 5 |
| `file_read_commands` | 5 / 5 |
| `never_prefix_approved` | 5 / 5 |
| `opaque_shell_constructs` | 5 / 5 |
| `plan_uses_classifier` | 5 / 5 |
| `process_wrappers` | 5 / 5 |
| `protected_dirs` | 5 / 5 |
| `protected_files` | 5 / 5 |
| `read_deny_blocks_edit` | 5 / 5 |
| `read_deny_blocks_write` | 5 / 5 |
| `read_outside_workdir` | 5 / 5 |
| `readonly_bash_outside_workdir` | 5 / 5 |
| `readonly_commands` | 5 / 5 |
| `readonly_git_forms` | 5 / 5 |
| `readonly_git_unsafe_flags` | 5 / 5 |
| `readonly_unsafe_flags` | 5 / 5 |
| `safe_env_vars` | 5 / 5 |
| `skill_invocation` | 5 / 5 |
| `tool_baseline` | 3 / 3 |

## 食い違い

なし。

## 計測の経緯(必ず併記する)

上の一致率は、記録を見てモデルとハーネスを直した**後**に、同じ記録に対して計測した値であり、独立したテストセットでの計測ではない。
README とテキスト出力の 1 行目にはこの数値を載せるが、補正前の値も併記する。

| 段階 | 有効ケース | 一致 | 一致率 |
| --- | --- | --- | --- |
| 1 回目の全件実行(ハーネスの不具合を含む) | 691 | 635 | 91.9% |
| ハーネス修正後の 2 回目の全件実行、モデル補正前 | 690 | 688 | 99.7%(モデル補正の一部は 1 回目の結果から先に反映済み) |
| モデル補正後(同じ記録で再計測) | 690 | 690 | 100.0% |
| M4: 知識ベース由来・変異別の 605 件(モデル補正前の初回、事前調整なし) | 605 | 595 | 98.3% |
| M4: 補正後(全 1,295 件で再計測) | 1,295 | 1,295 | 100.0% |
| 2026-11-12: Skill の起動 5 件を追加(補正前) | 5 | 1 | 20.0% |
| 2026-11-12: 補正後(全 1,300 件で再計測) | 1,300 | 1,300 | 100.0% |

対照ケース(SPEC §12.4): 記録用フックなしで実行した 11 件をフックありでも実行し、11 件とも結果が一致した(`oracle_records/2.1.322/controls.json`)。

## 1 回目の食い違い 56 件の分類

| 分類 | 件数 | ケース | 原因と対応 |
| --- | --- | --- | --- |
| ハーネスの問題 | 32 | spec-14-2-23〜27、29〜32、profile-protected-dirs-1〜4、profile-protected-files-1〜5、profile-read-deny-blocks-edit-4、profile-read-deny-blocks-write-4、profile-tool-baseline-1〜4、open-o-11-1〜5、open-o-02-2〜4 | 必須入力の不足(Edit・Write・WebFetch・Agent)、遅延ツール、MCP サーバーの不在、対照ケースでのシェル組み込みの見落とし、ネットワークなしでのツール失敗。DECISIONS D-030、D-031 で修正し全件を再実行 |
| モデルの誤り | 24 | open-o-04-1・2・5、open-o-05-1〜5、profile-readonly-bash-outside-workdir-1〜3・5、open-o-13-4、open-o-21-1〜5、random-019・238・294、profile-bare-xargs-stripped-4、profile-opaque-shell-constructs-4、open-o-17-5 | プロファイルと decide を実機に合わせた。DECISIONS D-032 |
| うちドキュメントと実機の不一致 | (5) | (モデルの誤り 24 件のうち、ドキュメントの記述が実機と違ったもの)open-o-04 系、ヒアドキュメント、`xargs` | 実機に合わせた(D-032)。いずれも実機のほうが厳しい |

2 回目で新たに見つかった 2 件:

| ケース | decide | 実機 | 分類 | 対応 |
| --- | --- | --- | --- | --- |
| `open-o-11-3`(Skill の起動) | ASK | EXECUTED | ドキュメントと実機の不一致(実機のほうが緩い) | `tool_baseline.Skill` を ALLOW に変更(D-033)。2026-11-12 に D-048 で一部訂正 |
| `profile-tool-baseline-3`(Glob) | ALLOW | REMOVED | ハーネスの問題(`-p` の 2.1.322 では Glob が提供されない) | ケースを Read に置き換え、その 1 件だけ再実行 |

## Skill の起動(2026-11-12 追加、D-048)

D-033 では「Skill の起動は確認なし」としていたが、確かめたのは `allowed-tools` も `hooks` もないスキルだけだった。
追加の 5 件(`profile-skill-invocation-1`〜`5`)で、スキルの内容によって結果が変わることを確認した。

| ケース | スキルの frontmatter | モード | 実機 |
| --- | --- | --- | --- |
| profile-skill-invocation-1 | なし | default | 確認なしで起動 |
| profile-skill-invocation-2 | `allowed-tools: Bash(touch *)` | default | 確認あり |
| profile-skill-invocation-3 | `allowed-tools: Bash` | default | 確認あり |
| profile-skill-invocation-4 | `hooks`(PreToolUse) | default | 確認あり |
| profile-skill-invocation-5 | `allowed-tools: Bash(touch *)` | acceptEdits | 確認あり |

補正前の permlens は 2〜5 を ALLOW と判定していた(食い違い 4 件、いずれもモデルの誤り)。プロファイルに `skill_invocation` を追加して直した。

同じ日に、オラクルのランナーとは別の実験スクリプトで 10 件を試した(`oracle_records/2.1.322/experiments/skill-allowed-tools/`)。
未信頼の作業ディレクトリでも確認が出ること、確認を承認すると `allowed-tools` が効いて後続の Bash が確認なしで通ること、
`deny: ["Skill"]` と `disable-model-invocation: true` が起動を止めることを確認した。

以前ここにあった「報告候補」は取り下げた。実機は、権限を増やすスキルの起動には確認を求めており、ドキュメントより緩いとは言えない。
ツール一覧(Permission required: Yes)とスキルのページ(既定でどのスキルも起動できる)の記述が食い違っている点だけが残る。

## M4 の食い違い 10 件の分類

すべてモデルの誤り(実機のほうが厳しい)。DECISIONS D-038 でプロファイルを直した。

| ケース | 内容 | 対応 |
| --- | --- | --- |
| kb-awk-exec-0-broad、kb-awk-file-0-broad | `Bash(awk *)` は `system(` を含むスクリプトと `-f` を承認しない | `never_prefix_approved` に awk の条件を追加 |
| kb-env-split-0-broad | `Bash(env *)` は `env -S` を承認しない | 同上(env の `-S`) |
| kb-eval-exec-0-broad、kb-exec-exec-0-broad、kb-source-file-0-broad | `eval`、`exec`、`source` はワイルドカードでは承認されない | `never_prefix_approved.commands` に追加 |
| kb-cp-target-dir-0-broad/exact、kb-mv-target-dir-0-broad/exact | `cp -t`、`mv -t` は完全一致の allow でも確認が出る | `never_approved_by_allow` を追加 |

逆に、`Bash(sed *)` は `sed 'e ...'`(コマンド実行)や `sed -i` を確認なしで通した。これは仕様どおりの挙動で、permlens は ESCALATES として報告する。
