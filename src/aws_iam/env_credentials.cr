module AwsIam
  class EnvCredentials < CredentialsProvider
    def initialize(@env : Hash(String, String) = ENV.to_h)
    end

    def fetch : Credentials?
      key_id = present("AWS_ACCESS_KEY_ID")
      secret = present("AWS_SECRET_ACCESS_KEY")
      return unless key_id || secret
      raise Error.new("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together") unless key_id && secret

      Credentials.new(key_id, secret, present("AWS_SESSION_TOKEN"))
    end

    private def present(name : String) : String?
      @env[name]?.presence
    end
  end
end
