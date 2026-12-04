module AwsIam
  # AWS Signature Version 4, Authorization header form.
  class Signer
    ALGORITHM = "AWS4-HMAC-SHA256"
    UNSIGNED  = {"authorization", "user-agent", "x-amzn-trace-id"}

    getter region : String
    getter service : String

    def initialize(@region : String, @service : String)
    end

    # The request's headers plus Host, X-Amz-Date, X-Amz-Security-Token and Authorization.
    def sign(credentials : Credentials, method : String, url : String | URI,
             headers : HTTP::Headers, body : String, time : Time) : HTTP::Headers
      uri = url.is_a?(URI) ? url : URI.parse(url)
      signed = HTTP::Headers.new
      headers.each { |name, values| values.each { |value| signed.add(name, value) } }
      signed["Host"] = host(uri)
      signed["X-Amz-Date"] = timestamp(time)
      token = credentials.session_token
      signed["X-Amz-Security-Token"] = token if token

      canonical = canonical_request(method, uri, signed, body)
      signature = signature(credentials, string_to_sign(canonical, time), time)
      signed["Authorization"] = String.build do |io|
        io << ALGORITHM << " Credential=" << credentials.access_key_id << '/' << scope(time)
        io << ", SignedHeaders=" << signed_headers(signed) << ", Signature=" << signature
      end
      signed
    end

    def canonical_request(method : String, uri : URI, headers : HTTP::Headers, body : String) : String
      String.build do |io|
        io << method.upcase << '\n'
        io << canonical_path(uri) << '\n'
        io << canonical_query(uri) << '\n'
        canonical_headers(headers).each { |name, value| io << name << ':' << value << '\n' }
        io << '\n' << signed_headers(headers) << '\n'
        io << hex_sha256(body)
      end
    end

    def string_to_sign(canonical_request : String, time : Time) : String
      {ALGORITHM, timestamp(time), scope(time), hex_sha256(canonical_request)}.join('\n')
    end

    def signature(credentials : Credentials, string_to_sign : String, time : Time) : String
      key = hmac("AWS4#{credentials.secret_access_key}".to_slice, time.to_utc.to_s("%Y%m%d"))
      key = hmac(key, @region)
      key = hmac(key, @service)
      key = hmac(key, "aws4_request")
      hmac(key, string_to_sign).hexstring
    end

    def scope(time : Time) : String
      "#{time.to_utc.to_s("%Y%m%d")}/#{@region}/#{@service}/aws4_request"
    end

    def signed_headers(headers : HTTP::Headers) : String
      canonical_headers(headers).map(&.first).join(';')
    end

    private def canonical_headers(headers : HTTP::Headers) : Array({String, String})
      list = [] of {String, String}
      headers.each do |name, values|
        name = name.downcase
        next if UNSIGNED.includes?(name)

        list << {name, values.join(',', &.strip.gsub(/\s+/, ' '))}
      end
      list.sort_by!(&.first)
    end

    private def canonical_path(uri : URI) : String
      path = URI.new(path: uri.path).normalize.path
      segments = path.split('/').reject(&.empty?)
      return "/" if segments.empty?

      # Escapes are encoded again: every service but S3 expects double encoding.
      canonical = "/" + segments.join('/') { |segment| encode(segment) }
      path.ends_with?('/') ? canonical + "/" : canonical
    end

    private def canonical_query(uri : URI) : String
      query = uri.query
      return "" if query.nil? || query.empty?

      pairs = query.split('&').reject(&.empty?).map do |pair|
        name, _, value = pair.partition('=')
        {encode(URI.decode(name)), encode(URI.decode(value))}
      end
      pairs.sort!.join('&') { |(name, value)| "#{name}=#{value}" }
    end

    private def host(uri : URI) : String
      host = uri.host || raise Error.new("URL has no host: #{uri}")
      port = uri.port
      return host if port.nil? || port == URI.default_port(uri.scheme.to_s)

      "#{host}:#{port}"
    end

    private def encode(value : String) : String
      URI.encode_path_segment(value)
    end

    private def timestamp(time : Time) : String
      time.to_utc.to_s("%Y%m%dT%H%M%SZ")
    end

    private def hex_sha256(data : String) : String
      Digest::SHA256.hexdigest(data)
    end

    private def hmac(key : Bytes, data : String) : Bytes
      OpenSSL::HMAC.digest(:sha256, key, data)
    end
  end
end
