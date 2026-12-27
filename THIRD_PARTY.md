# Third-party rules

`src/rules.toml` holds 54 rules. 13 were transcribed on 2026-06-23 from two rule collections, and 41 were added on 2026-12-27. The patterns are rewritten for the Rust `regex` crate, which has no lookaround.

| Collection | Revision checked | Licence |
|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks), `config/gitleaks.toml` | `8ad8470035d31a209322c580153b45c18e21b980` | MIT, Copyright (c) 2019 Zachary Rice |
| [Kingfisher](https://github.com/mongodb/kingfisher), `crates/kingfisher-rules/data/rules/` | `f1692a44814368c4975d2e1c36906a7d8b4eb063` | Apache-2.0, Copyright 2025-2026 MongoDB, Inc. |

The original commit did not record a source for each of the first 13 rules. This table names the closest upstream rule, from a comparison on 2026-12-26 with the last revisions before the transcription.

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

The rules of version 0.5 have these sources. A rule without a source was written for leakmask.

| Rule | gitleaks | Kingfisher file |
|---|---|---|
| `1password-service-account` | `1password-service-account-token` | `onepassword.yml` |
| `age-secret-key` | `age-secret-key` | `age.yml` |
| `airtable-token` | `airtable-personnal-access-token` | `airtable.yml` |
| `databricks-token` | `databricks-api-token` | `databricks.yml` |
| `digitalocean-token` | `digitalocean-access-token`, `digitalocean-pat`, `digitalocean-refresh-token` | `digitalocean.yml` |
| `doppler-token` | `doppler-api-token` | `doppler.yml` |
| `figma-token` | - | `figma.yml` |
| `fly-token` | `flyio-access-token` | `flyio.yml` |
| `gitlab-deploy-or-runner-token` | `gitlab-deploy-token`, `gitlab-runner-authentication-token`, `gitlab-runner-authentication-token-routable` | `gitlab.yml` |
| `google-oauth-access-token` | - | `googleoauth2.yml` |
| `google-oauth-client-secret` | - | `google.yml` |
| `grafana-token` | `grafana-cloud-api-token`, `grafana-service-account-token` | `grafana.yml` |
| `groq-api-key` | - | `groq.yml` |
| `heroku-api-key` | `heroku-api-key-v2` | `heroku.yml` |
| `hugging-face-token` | `huggingface-access-token`, `huggingface-organization-api-token` | `huggingface.yml` |
| `linear-api-key` | `linear-api-key` | `linear.yml` |
| `netlify-token` | - | `netlify.yml` |
| `notion-token` | `notion-api-token` | `notion.yml` |
| `npm-token` | `npm-access-token` | `npm.yml` |
| `perplexity-api-key` | `perplexity-api-key` | `perplexity.yml` |
| `postman-api-key` | `postman-api-token` | `postman.yml` |
| `pulumi-token` | `pulumi-api-token` | `pulumi.yml` |
| `pypi-token` | `pypi-upload-token` | `pypi.yml` |
| `replicate-token` | - | `replicate.yml` |
| `resend-api-key` | - | `resend.yml` |
| `rubygems-api-key` | `rubygems-api-token` | `rubygems.yml` |
| `sendgrid-api-key` | `sendgrid-api-token` | `sendgrid.yml` |
| `sentry-token` | `sentry-user-token`, `sentry-org-token` | `sentry.yml` |
| `shopify-token` | `shopify-access-token`, `shopify-custom-access-token`, `shopify-private-app-access-token`, `shopify-shared-secret` | `shopify.yml` |
| `slack-app-token` | `slack-app-token` | `slack.yml` |
| `slack-webhook` | `slack-webhook-url` | `slack.yml` |
| `stripe-test-key` | `stripe-access-token` | `stripe.yml` |
| `supabase-secret-key` | - | `supabase.yml` |
| `tavily-api-key` | - | `tavily.yml` |
| `telegram-bot-token` | `telegram-bot-api-token` | `telegram.yml` |
| `vault-token` | `vault-service-token`, `vault-batch-token` | `hashicorp.yml` |
| `vercel-token` | - | `vercel.yml` |
| `private-key` | `private-key` | `pem.yml` |
| `json-web-token` | `jwt` | `jwt.yml` |
| `bearer-token` | - | - |
| `link-password` | - | - |

The notice file of Kingfisher at that revision lists rule files that come from other projects. None of the files in the two tables is on that list. Newer Kingfisher releases also carry CC-BY-SA-4.0 material, so check the notice file again before you copy a rule from them.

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
