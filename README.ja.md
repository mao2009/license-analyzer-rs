# license-analyzer-rs (日本語概要)

Rust製OSSライセンス解析ツール。ライセンス・依存関係・コード由来・コード類似性を
決定論的に解析し、Owner管理のライセンス契約(Contract as SSOT)に基づいて判定します。

> 本ツールは技術的なライセンス解析を行うものであり、法的助言ではありません。
> ライセンス互換性は条件付きの技術的義務として報告され、最終的な法的結論は出しません。

## 状態 (v0.1.0)

- 実装・テスト済み: SPDX式解析、ライセンスファイル/宣言/ヘッダ検出、Cargo依存グラフ、
  条件付き互換性評価、由来台帳の検証、契約の弱体化検出(信頼済みbase比較・HEAD拘束承認)、
  CLI、MCP(読み取り専用10ツール)。
- 部分的に検証: ライセンス本文の推定(ヒューリスティック)、独自条項検出、コード類似性
  (合成fixture)、配布物監査。
- 未対応: SARIF、baseline、バイナリ逆解析、言語横断の意味解析、GUI/Web/LLM。
- CI: [PR #2](https://github.com/mao2009/license-analyzer-rs/pull/2) 参照。contract-changeはOwner bootstrap承認待ち、macOSは未完了。全項目greenとは主張しません。
- 一部未検証: 他プロジェクトでの完全なcheck。

空の解析結果・読めないファイル・未対応範囲は **PASSとして扱いません**。
不明なライセンス本文はMITと推定しません。

## 使い方

```sh
cargo build --workspace
cargo run -p license-cli -- --path . init
cargo run -p license-cli -- --path . check
cargo run -p license-cli -- --path . check --format json
```

終了コード: `0` ブロック指摘なし、`1` ブロック指摘あり、`2` 設定・入力エラー
(契約不正、パストラバーサル拒否)または `--strict` 時の解析未完了。

詳細は [README.md](README.md) と [docs/](docs/) を参照してください。
ライセンスはMITです。
