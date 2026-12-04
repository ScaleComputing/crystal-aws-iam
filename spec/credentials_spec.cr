require "./spec_helper"

private class ServedRequest
  property authorization : String?
  property path : String?
end

private def with_endpoint(status = 200, body = "", delay = Time::Span.zero, &)
  served = ServedRequest.new
  server = HTTP::Server.new do |context|
    sleep delay unless delay.zero?
    served.authorization = context.request.headers["Authorization"]?
    served.path = context.request.resource
    context.response.status_code = status
    context.response.print(body)
  end
  address = server.bind_tcp("127.0.0.1", 0)
  spawn { server.listen }
  until server.listening?
    Fiber.yield
  end
  begin
    yield "http://127.0.0.1:#{address.port}", served
  ensure
    server.close
  end
end

private class CountingProvider < AwsIam::CredentialsProvider
  getter calls = Atomic(Int32).new(0)
  property answer : AwsIam::Credentials?
  property? failing = false

  def initialize(@answer : AwsIam::Credentials?, @delay : Time::Span = Time::Span.zero)
  end

  def fetch : AwsIam::Credentials?
    calls.add(1)
    sleep @delay unless @delay.zero?
    raise AwsIam::Error.new("down") if failing?
    @answer
  end
end

ECS_JSON = {
  "RoleArn"         => "arn:aws:iam::123456789012:role/web",
  "AccessKeyId"     => "ASIAEXAMPLE",
  "SecretAccessKey" => "secret",
  "Token"           => "session",
  "Expiration"      => "2026-12-03T18:00:00Z",
}.to_json

describe AwsIam::EnvCredentials do
  it "reads the environment" do
    creds = AwsIam::EnvCredentials.new({"AWS_ACCESS_KEY_ID" => "AKID", "AWS_SECRET_ACCESS_KEY" => "secret",
                                        "AWS_SESSION_TOKEN" => "token"}).credentials
    creds.access_key_id.should eq("AKID")
    creds.secret_access_key.should eq("secret")
    creds.session_token.should eq("token")
    creds.expiration.should be_nil
  end

  it "has no session token by default" do
    AwsIam::EnvCredentials.new({"AWS_ACCESS_KEY_ID" => "AKID", "AWS_SECRET_ACCESS_KEY" => "secret",
                                "AWS_SESSION_TOKEN" => ""}).credentials.session_token.should be_nil
  end

  it "is not configured without keys" do
    AwsIam::EnvCredentials.new({} of String => String).fetch.should be_nil
  end

  it "refuses half a key pair" do
    expect_raises(AwsIam::Error) { AwsIam::EnvCredentials.new({"AWS_ACCESS_KEY_ID" => "AKID"}).fetch }
  end
end

describe AwsIam::EcsCredentials do
  it "reads the container endpoint" do
    with_endpoint(body: ECS_JSON) do |url, served|
      provider = AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => "#{url}/v2/creds",
                                             "AWS_CONTAINER_AUTHORIZATION_TOKEN"  => "auth-token"})
      creds = provider.credentials
      creds.access_key_id.should eq("ASIAEXAMPLE")
      creds.secret_access_key.should eq("secret")
      creds.session_token.should eq("session")
      creds.expiration.should eq(Time.utc(2026, 12, 3, 18, 0, 0))
      served.path.should eq("/v2/creds")
      served.authorization.should eq("auth-token")
    end
  end

  it "reads the authorization token from a file" do
    with_endpoint(body: ECS_JSON) do |url, served|
      File.tempfile("token") do |file|
        file.print("file-token\n")
        file.flush
        AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI"     => url,
                                    "AWS_CONTAINER_AUTHORIZATION_TOKEN"      => "ignored",
                                    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE" => file.path}).fetch
      ensure
        file.delete
      end
      served.authorization.should eq("file-token")
    end
  end

  it "reads the relative URI from the ECS host without authorization" do
    with_endpoint(body: ECS_JSON) do |url, served|
      provider = AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" => "/v2/credentials/abc",
                                             "AWS_CONTAINER_AUTHORIZATION_TOKEN"      => "auth-token"}, host: url)
      provider.credentials.access_key_id.should eq("ASIAEXAMPLE")
      served.path.should eq("/v2/credentials/abc")
      served.authorization.should be_nil
    end
  end

  it "reads an answer without session token" do
    json = {"AccessKeyId" => "AKID", "SecretAccessKey" => "secret", "Expiration" => "2026-12-03T18:00:00.123Z"}.to_json
    with_endpoint(body: json) do |url|
      creds = AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => url}).credentials
      creds.session_token.should be_nil
      creds.expiration.should eq(Time.utc(2026, 12, 3, 18, 0, 0, nanosecond: 123_000_000))
    end
  end

  it "prefers the relative URI" do
    provider = AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" => "/v2/credentials/abc",
                                           "AWS_CONTAINER_CREDENTIALS_FULL_URI"     => "http://127.0.0.1/x"})
    provider.endpoint.to_s.should eq("http://169.254.170.2/v2/credentials/abc")
  end

  it "is not configured without a URI" do
    AwsIam::EcsCredentials.new({} of String => String).fetch.should be_nil
  end

  it "refuses plain http to other hosts" do
    expect_raises(AwsIam::Error, /must use https/) do
      AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => "http://10.0.0.1/creds"}).fetch
    end
    AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => "https://creds.example/x"}).endpoint.should_not be_nil
    AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => "http://[::1]:80/x"}).endpoint.should_not be_nil
  end

  it "allows the ECS, EKS and loopback hosts over plain http" do
    %w[http://169.254.170.2/x http://169.254.170.23/x http://[fd00:ec2::23]/x http://localhost/x http://127.0.0.2/x].each do |full|
      AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => full}).endpoint.should_not be_nil
    end
  end

  it "refuses other schemes and look-alike hosts" do
    %w[ftp://127.0.0.1/x http://localhost.evil.example/x http://169.254.170.2.evil.example/x].each do |full|
      expect_raises(AwsIam::Error, /must use https/) do
        AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => full}).endpoint
      end
    end
  end

  it "refuses a full URI without host" do
    expect_raises(AwsIam::Error, /has no host/) do
      AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => "https:///x"}).fetch
    end
  end

  it "refuses an empty token file" do
    File.tempfile("token") do |file|
      file.print(" \n")
      file.flush
      expect_raises(AwsIam::Error, /AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE is empty/) do
        AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI"     => "http://127.0.0.1/x",
                                    "AWS_CONTAINER_AUTHORIZATION_TOKEN"      => "ignored",
                                    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE" => file.path}).fetch
      end
    ensure
      file.delete
    end
  end

  it "raises when the token file cannot be read" do
    expect_raises(AwsIam::Error, /cannot read/) do
      AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI"     => "http://127.0.0.1/x",
                                  "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE" => Dir.tempdir}).fetch
    end
    expect_raises(AwsIam::Error, /cannot read/) do
      AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI"     => "http://127.0.0.1/x",
                                  "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE" => "/nonexistent/token"}).fetch
    end
  end

  it "refuses a token with a line break" do
    with_endpoint(body: ECS_JSON) do |url|
      expect_raises(AwsIam::Error, /line break/) do
        AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => url,
                                    "AWS_CONTAINER_AUTHORIZATION_TOKEN"  => "a\r\nX-Evil: 1"}).fetch
      end
    end
  end

  it "raises on an error status" do
    with_endpoint(status: 500) do |url|
      expect_raises(AwsIam::Error, /answered 500/) do
        AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => url}).fetch
      end
    end
  end

  it "raises on a client error status" do
    with_endpoint(status: 403) do |url|
      expect_raises(AwsIam::Error, /answered 403/) do
        AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => url}).fetch
      end
    end
  end

  it "raises on a timeout" do
    with_endpoint(body: ECS_JSON, delay: 200.milliseconds) do |url|
      expect_raises(AwsIam::Error, /unreachable/) do
        AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => url}, read_timeout: 20.milliseconds).fetch
      end
    end
  end

  it "raises on unreadable JSON" do
    with_endpoint(body: %({"AccessKeyId": 1})) do |url|
      expect_raises(AwsIam::Error, /unreadable JSON/) do
        AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => url}).fetch
      end
    end
  end

  it "raises when unreachable" do
    port = with_endpoint { |url| URI.parse(url).port }
    expect_raises(AwsIam::Error, /unreachable/) do
      AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => "http://127.0.0.1:#{port}/"}).fetch
    end
  end
end

describe AwsIam::CredentialsChain do
  it "answers with the first configured provider" do
    env = AwsIam::EnvCredentials.new({} of String => String)
    with_endpoint(body: ECS_JSON) do |url|
      ecs = AwsIam::EcsCredentials.new({"AWS_CONTAINER_CREDENTIALS_FULL_URI" => url})
      AwsIam::CredentialsChain.new(env, ecs).credentials.access_key_id.should eq("ASIAEXAMPLE")
    end
  end

  it "raises on a misconfigured provider instead of trying the next" do
    env = AwsIam::EnvCredentials.new({"AWS_ACCESS_KEY_ID" => "AKID"})
    ecs = CountingProvider.new(EXAMPLE_CREDENTIALS)
    expect_raises(AwsIam::Error) { AwsIam::CredentialsChain.new(env, ecs).credentials }
    ecs.calls.get.should eq(0)
  end

  it "raises when nothing is configured" do
    chain = AwsIam::CredentialsChain.new(AwsIam::EnvCredentials.new({} of String => String))
    chain.fetch.should be_nil
    expect_raises(AwsIam::Error, /no AWS credentials/) { chain.credentials }
  end
end

describe AwsIam::CachedCredentials do
  expiration = Time.utc(2026, 12, 3, 18, 0, 0)
  expiring = AwsIam::Credentials.new("AKID", "secret", "token", expiration)

  it "refetches shortly before expiration" do
    now = expiration - 1.hour
    inner = CountingProvider.new(expiring)
    cached = AwsIam::CachedCredentials.new(inner, 5.minutes, -> { now })

    cached.credentials.should eq(expiring)
    now = expiration - 6.minutes
    cached.credentials
    inner.calls.get.should eq(1)

    now = expiration - 4.minutes
    cached.credentials
    inner.calls.get.should eq(2)
  end

  it "refetches at the refresh boundary" do
    now = expiration - 1.hour
    inner = CountingProvider.new(expiring)
    cached = AwsIam::CachedCredentials.new(inner, 5.minutes, -> { now })
    cached.credentials
    now = expiration - 5.minutes
    cached.credentials
    inner.calls.get.should eq(2)
  end

  it "refetches after clear" do
    inner = CountingProvider.new(EXAMPLE_CREDENTIALS)
    cached = AwsIam::CachedCredentials.new(inner)
    cached.credentials
    cached.clear
    cached.credentials
    inner.calls.get.should eq(2)
  end

  it "caches nothing when the provider is not configured" do
    inner = CountingProvider.new(nil)
    cached = AwsIam::CachedCredentials.new(inner)
    cached.fetch.should be_nil
    expect_raises(AwsIam::Error, /no AWS credentials/) { cached.credentials }
    inner.calls.get.should eq(2)
  end

  it "keeps credentials without expiration" do
    inner = CountingProvider.new(EXAMPLE_CREDENTIALS)
    cached = AwsIam::CachedCredentials.new(inner)
    3.times { cached.credentials }
    inner.calls.get.should eq(1)
  end

  it "serves unexpired credentials when a refetch fails" do
    now = expiration - 1.minute
    inner = CountingProvider.new(expiring)
    cached = AwsIam::CachedCredentials.new(inner, 5.minutes, -> { now })
    cached.credentials
    inner.failing = true
    cached.credentials.should eq(expiring)

    now = expiration
    expect_raises(AwsIam::Error, "down") { cached.credentials }
  end

  it "fetches once under concurrent callers" do
    inner = CountingProvider.new(EXAMPLE_CREDENTIALS, 50.milliseconds)
    cached = AwsIam::CachedCredentials.new(inner)
    context = Fiber::ExecutionContext::Parallel.new("callers", 4)
    results = Channel(AwsIam::Credentials).new(16)
    16.times { context.spawn { results.send(cached.credentials) } }
    16.times { results.receive.should eq(EXAMPLE_CREDENTIALS) }
    inner.calls.get.should eq(1)
  end
end

describe AwsIam::Credentials do
  it "hides the secret" do
    creds = AwsIam::Credentials.new("AKID", "very-secret", "token-value")
    creds.inspect.should_not contain("very-secret")
    creds.to_s.should_not contain("token-value")
  end
end
