require "./spec_helper"

private struct Vector
  getter name : String
  getter method : String
  getter url : String
  getter headers = HTTP::Headers.new
  getter body : String
  getter credentials : AwsIam::Credentials
  getter region : String
  getter service : String
  getter time : Time

  def initialize(@dir : String)
    @name = File.basename(dir)
    head, _, @body = File.read(File.join(dir, "request.txt")).partition("\n\n")
    lines = head.lines
    @method, _, rest = lines.shift.partition(' ')
    target = rest.rpartition(' ').first
    fields = [] of {String, String}
    lines.each do |line|
      if line.starts_with?(' ') || line.starts_with?('\t')
        name, value = fields.pop
        fields << {name, "#{value} #{line}"}
      else
        name, _, value = line.partition(':')
        fields << {name, value}
      end
    end
    fields.each { |(name, value)| @headers.add(name, value) }
    @url = "https://#{@headers["Host"]}#{target}"

    context = JSON.parse(File.read(File.join(dir, "context.json")))
    creds = context["credentials"]
    @credentials = AwsIam::Credentials.new(creds["access_key_id"].as_s, creds["secret_access_key"].as_s,
      creds["token"]?.try(&.as_s))
    @region = context["region"].as_s
    @service = context["service"].as_s
    @time = Time::Format::ISO_8601_DATE_TIME.parse(context["timestamp"].as_s)
    @headers["X-Amz-Content-Sha256"] = Digest::SHA256.hexdigest(@body) if context["sign_body"].as_bool
  end

  def expected(file : String) : String
    File.read(File.join(@dir, file)).chomp
  end
end

describe AwsIam::Signer do
  Dir.glob("#{__DIR__}/fixtures/sigv4/*/").sort.each do |dir|
    vector = Vector.new(dir.rchop('/'))

    describe vector.name do
      signer = AwsIam::Signer.new(vector.region, vector.service)
      signed = signer.sign(vector.credentials, vector.method, vector.url, vector.headers, vector.body, vector.time)
      canonical = signer.canonical_request(vector.method, URI.parse(vector.url), signed.dup.tap(&.delete("Authorization")), vector.body)

      it "builds the canonical request" do
        canonical.should eq(vector.expected("header-canonical-request.txt"))
      end

      it "builds the string to sign" do
        signer.string_to_sign(canonical, vector.time).should eq(vector.expected("header-string-to-sign.txt"))
      end

      it "signs" do
        signature = vector.expected("header-signature.txt")
        signed["Authorization"].should eq(
          "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " \
          "SignedHeaders=#{signer.signed_headers(signed)}, Signature=#{signature}")
      end
    end
  end

  it "leaves the caller's headers alone" do
    headers = HTTP::Headers{"Content-Type" => "text/plain"}
    AwsIam::Signer.new("us-east-1", "sts").sign(EXAMPLE_CREDENTIALS, "POST", "https://sts.amazonaws.com/", headers, "", EXAMPLE_TIME)
    headers.should eq(HTTP::Headers{"Content-Type" => "text/plain"})
  end

  it "encodes escaped path segments twice" do
    signer = AwsIam::Signer.new("us-east-1", "service")
    canonical = signer.canonical_request("GET", URI.parse("https://example.amazonaws.com/a%20b/c"), HTTP::Headers.new, "")
    canonical.lines[1].should eq("/a%2520b/c")
  end

  it "keeps a non-default port in Host" do
    signed = AwsIam::Signer.new("us-east-1", "sts").sign(EXAMPLE_CREDENTIALS, "GET", "https://localhost:8443/", HTTP::Headers.new, "", EXAMPLE_TIME)
    signed["Host"].should eq("localhost:8443")
  end
end
