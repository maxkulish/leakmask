# Third-party rules

`src/rules.toml` holds 13 rules. They were transcribed on 2026-06-23 from two rule collections and rewritten for the Rust `regex` crate, which has no lookaround.

| Collection | Revision checked | Licence |
|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks), `config/gitleaks.toml` | `8ad8470035d31a209322c580153b45c18e21b980` | MIT, Copyright (c) 2019 Zachary Rice |
| [Kingfisher](https://github.com/mongodb/kingfisher), `crates/kingfisher-rules/data/rules/` | `f1692a44814368c4975d2e1c36906a7d8b4eb063` | Apache-2.0, Copyright 2025-2026 MongoDB, Inc. |

The original commit did not record a source for each rule. This table names the closest upstream rule, from a comparison on 2026-12-26 with the last revisions before the transcription.

| Rule | gitleaks | Kingfisher file |
|---|---|---|
| `aws-access-key-id` | `aws-access-token` | `aws.yml` |
| `gcp-api-key` | `gcp-api-key` | `google.yml` |
| `github-token` | `github-pat`, `github-oauth`, `github-app-token`, `github-refresh-token` | `github.yml` |
| `github-fine-grained-pat` | `github-fine-grained-pat` | `github.yml` |
| `gitlab-pat` | `gitlab-pat` | `gitlab.yml` |
| `gitlab-pipeline-trigger-token` | `gitlab-ptt` | `gitlab.yml` |
| `gitlab-runner-registration-token` | `gitlab-rrt` | `gitlab.yml` |
| `slack-token` | `slack-*-token` | `slack.yml` |
| `stripe-secret-key` | `stripe-access-token` | `stripe.yml` |
| `anthropic-api-key` | `anthropic-api-key` | `anthropic.yml` |
| `openai-api-key` | `openai-api-key` | `openai.yml` |
| `xai-api-key` | - | `xAI.yml` |
| `generic-api-key` | `generic-api-key` | `generic.yml` |

The notice file of Kingfisher at that revision lists rule files that come from other projects. None of the files above is on that list. Newer Kingfisher releases also carry CC-BY-SA-4.0 material, so check the notice file again before you copy a rule from them.

## gitleaks licence

```text
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
