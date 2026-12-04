module AwsIam
  # The body of an OpenBao/Vault `auth/aws/login` request, `iam` method.
  module Login
    DEFAULT_REGION   = "us-east-1"
    STS_BODY         = "Action=GetCallerIdentity&Version=2011-06-15"
    CONTENT_TYPE     = "application/x-www-form-urlencoded; charset=utf-8"
    SERVER_ID_HEADER = "X-Vault-AWS-IAM-Server-ID"

    def self.sts_url(region : String = DEFAULT_REGION) : String
      region == DEFAULT_REGION ? "https://sts.amazonaws.com/" : "https://sts.#{region}.amazonaws.com/"
    end

    def self.body(credentials : Credentials, role : String? = nil, server_id : String? = nil,
                  region : String = DEFAULT_REGION, sts_url : String = sts_url(region),
                  time : Time = Time.utc) : String
      data(credentials, role, server_id, region, sts_url, time).to_json
    end

    def self.data(credentials : Credentials, role : String? = nil, server_id : String? = nil,
                  region : String = DEFAULT_REGION, sts_url : String = sts_url(region),
                  time : Time = Time.utc) : Hash(String, String)
      headers = HTTP::Headers{"Content-Type" => CONTENT_TYPE}
      headers[SERVER_ID_HEADER] = server_id if server_id
      signed = Signer.new(region, "sts").sign(credentials, "POST", sts_url, headers, STS_BODY, time)

      data = {} of String => String
      data["role"] = role if role
      data["iam_http_request_method"] = "POST"
      data["iam_request_url"] = Base64.strict_encode(sts_url)
      data["iam_request_body"] = Base64.strict_encode(STS_BODY)
      data["iam_request_headers"] = Base64.strict_encode(headers_json(signed))
      data
    end

    # Header names as Go writes them; the server derives Host from the URL.
    private def self.headers_json(headers : HTTP::Headers) : String
      map = {} of String => Array(String)
      headers.each do |name, values|
        next if name.compare("Host", case_insensitive: true).zero?

        map[go_name(name)] = values
      end
      map.to_a.sort_by!(&.first).to_h.to_json
    end

    private def self.go_name(name : String) : String
      name.split('-').join('-', &.capitalize)
    end
  end
end
