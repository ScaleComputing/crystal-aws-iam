# CLAUDE.md

## Overview

Crystal shard that prepares an OpenBao/Vault `auth/aws/login` request (`iam`
method) so a service on AWS ECS logs in holding no secret. Built for
`../rpm5`, which reads its secrets from OpenBao; nothing else uses it yet.

Scope, kept on purpose:

- Credentials from the environment or the ECS container endpoint. No profiles,
  no IMDS, no `AssumeRole`, no `~/.aws` files.
- SigV4 in the Authorization header form only. No presigned URLs, no chunked
  payloads.
- It never talks to OpenBao. The caller posts `Login.body` itself. The only
  network access is the ECS credentials endpoint.
- No dependencies beyond Crystal's stdlib.

**Add only what `../rpm5` needs.** A change here that `../rpm5` depends on
needs the matching change there.

## Layout

- `src/aws_iam.cr`: requires, `AwsIam::Error`, `VERSION`.
- `src/aws_iam/credentials*.cr`, `env_credentials.cr`, `ecs_credentials.cr`,
  `cached_credentials.cr`: `CredentialsProvider.default` chains env → ECS,
  cached until 5 minutes before expiration.
- `src/aws_iam/signer.cr`: SigV4.
- `src/aws_iam/login.cr`: the signed `sts:GetCallerIdentity` and the login JSON.
  Header names are written the way Go does: the server is Go.
- `spec/fixtures/sigv4`: AWS SigV4 test suite vectors, copied verbatim
  (`SOURCE` says from where). Never edit them; a failing vector is a signer bug.

## Conventions

Same as `../rpm5`:

- Comments: only when really needed, ≤4 lines, short sentences, no prose, no
  history, never the obvious, no `, so ...`. A comment that can't be short means
  restructure the code.
- `return`, never `return nil`. Inline `if` when the condition is simple.
- Never use the `record` macro.
- Errors raised to the caller are `AwsIam::Error`. A provider returns nil when
  its source is not configured and raises when it is but fails.
- Never log or put credentials in an exception message.
- Specs need no network and no AWS account: ECS responses come from a local
  `HTTP::Server`, time is passed in.

## Commands

```sh
crystal spec                  # All specs
crystal tool format src spec  # Format
ameba                         # Lint
```

Bump `version` in `shard.yml` and `AwsIam::VERSION` together.
