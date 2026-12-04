require "socket"

module AwsIam
  class EcsCredentials < CredentialsProvider
    HOST         = "http://169.254.170.2"
    RELATIVE_URI = "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
    FULL_URI     = "AWS_CONTAINER_CREDENTIALS_FULL_URI"
    TOKEN        = "AWS_CONTAINER_AUTHORIZATION_TOKEN"
    TOKEN_FILE   = "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"
    PLAIN_HOSTS  = {"localhost", "169.254.170.2", "169.254.170.23", "fd00:ec2::23"}

    private struct Answer
      include JSON::Serializable

      @[JSON::Field(key: "AccessKeyId")]
      getter access_key_id : String
      @[JSON::Field(key: "SecretAccessKey")]
      getter secret_access_key : String
      @[JSON::Field(key: "Token")]
      getter token : String?
      @[JSON::Field(key: "Expiration")]
      getter expiration : String?
    end

    def initialize(@env : Hash(String, String) = ENV.to_h,
                   @connect_timeout : Time::Span = 2.seconds,
                   @read_timeout : Time::Span = 5.seconds,
                   @host : String = HOST)
    end

    # The relative URI wins over the full one, as in the AWS SDKs.
    def endpoint : URI?
      if relative = present(RELATIVE_URI)
        URI.parse(@host + relative)
      elsif full = present(FULL_URI)
        uri = URI.parse(full)
        raise Error.new("#{FULL_URI} has no host: #{full}") if uri.host.presence.nil?
        raise Error.new("#{FULL_URI} must use https or a loopback or ECS host: #{full}") unless allowed?(uri)
        uri
      end
    end

    def fetch : Credentials?
      uri = endpoint
      return unless uri

      parse(get(uri, present(RELATIVE_URI) ? nil : authorization))
    end

    private def get(uri : URI, authorization : String?) : String
      headers = HTTP::Headers{"Accept" => "application/json"}
      headers["Authorization"] = authorization if authorization
      client = HTTP::Client.new(uri)
      client.connect_timeout = @connect_timeout
      client.read_timeout = @read_timeout
      response = client.get(uri.request_target, headers)
      raise Error.new("credentials endpoint answered #{response.status_code}") unless response.success?
      response.body
    rescue ex : IO::Error | OpenSSL::Error
      raise Error.new("credentials endpoint unreachable: #{ex.message}", ex)
    ensure
      client.try &.close
    end

    private def parse(body : String) : Credentials
      answer = Answer.from_json(body)
      expiration = answer.expiration.try { |stamp| Time::Format::ISO_8601_DATE_TIME.parse(stamp) }
      Credentials.new(answer.access_key_id, answer.secret_access_key, answer.token.presence, expiration)
    rescue ex : JSON::ParseException | Time::Format::Error
      raise Error.new("credentials endpoint answered unreadable JSON: #{ex.message}", ex)
    end

    private def authorization : String?
      name, token = token_source
      return unless token
      raise Error.new("#{name} is empty") if token.empty?
      raise Error.new("#{name} must not contain a line break") if token.includes?('\r') || token.includes?('\n')

      token
    end

    # The file wins over the variable, as in the AWS SDKs.
    private def token_source : {String, String?}
      path = present(TOKEN_FILE)
      return {TOKEN, present(TOKEN)} unless path

      {TOKEN_FILE, File.read(path).strip}
    rescue ex : IO::Error
      raise Error.new("cannot read #{TOKEN_FILE}: #{ex.message}", ex)
    end

    private def allowed?(uri : URI) : Bool
      return true if uri.scheme == "https"
      return false unless uri.scheme == "http"

      host = uri.host.to_s.lchop('[').rchop(']')
      return true if PLAIN_HOSTS.includes?(host)

      Socket::IPAddress.valid?(host) && Socket::IPAddress.new(host, 0).loopback?
    end

    private def present(name : String) : String?
      @env[name]?.presence
    end
  end
end
