# aws-iam

Prepares an [OpenBao](https://openbao.org) (or Vault) login with the AWS IAM
auth method, so a Crystal service on AWS ECS logs in holding no secret.

The shard gets AWS credentials and signs an `sts:GetCallerIdentity` request
with SigV4; you send the resulting body to `auth/aws/login`. It never talks to
OpenBao, and its only network access is the ECS credentials endpoint.

## Installation

```yaml
dependencies:
  aws-iam:
    github: ScaleComputing/crystal-aws-iam
```

## Usage

```crystal
require "http/client"
require "aws_iam"

# Environment variables first, then the ECS container endpoint.
# Cached until 5 minutes before expiration; safe to share between fibers.
provider = AwsIam::CredentialsProvider.default

body = AwsIam::Login.body(
  provider.credentials,
  role: "web",
  server_id: "openbao.example", # must match the server's iam_server_id_header_value
)

response = HTTP::Client.post("https://openbao.example/v1/auth/aws/login",
  headers: HTTP::Headers{"Content-Type" => "application/json"},
  body: body)
raise "login refused: #{response.status_code}" unless response.success?

token = JSON.parse(response.body)["auth"]["client_token"].as_s
```

Credentials come from:

- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`
  (`AwsIam::EnvCredentials`, for development).
- `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, else
  `AWS_CONTAINER_CREDENTIALS_FULL_URI` with optional
  `AWS_CONTAINER_AUTHORIZATION_TOKEN` or `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`
  (`AwsIam::EcsCredentials`). A full URI must be `https` or point at a loopback
  or ECS address.

Regional STS endpoints: pass `region: "eu-west-1"` (signs for
`https://sts.eu-west-1.amazonaws.com/`) or an explicit `sts_url:`. The server's
`sts_endpoint` and `sts_region` must agree.

`AwsIam::Signer` signs any request with SigV4 (Authorization header form):

```crystal
signer = AwsIam::Signer.new("us-east-1", "sts")
headers = signer.sign(credentials, "POST", "https://sts.amazonaws.com/",
  HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"}, body, Time.utc)
```

## Development

```sh
crystal spec
crystal tool format src spec
ameba
```

The signer is checked against vectors from the AWS SigV4 test suite
(`spec/fixtures/sigv4`, source noted there).

## Author

Hugo Parente Lima <hugo@scalecomputing.com>

## License

Copyright (c) 2026 Scale Computing, Inc. Released under the MIT License, see
[LICENSE](LICENSE).
