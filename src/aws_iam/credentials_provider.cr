module AwsIam
  abstract class CredentialsProvider
    # Nil when this source is not configured; raises `Error` when it is but fails.
    abstract def fetch : Credentials?

    def credentials : Credentials
      fetch || raise Error.new("no AWS credentials found")
    end

    # Environment, then the ECS container endpoint, cached until shortly before expiration.
    def self.default : CredentialsProvider
      CachedCredentials.new(CredentialsChain.new(EnvCredentials.new, EcsCredentials.new))
    end
  end
end
