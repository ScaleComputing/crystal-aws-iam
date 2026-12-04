require "./spec_helper"

private def decode(data, key) : String
  value = data[key]
  value.should_not contain('\n')
  Base64.decode_string(value)
end

private def session_credentials
  AwsIam::Credentials.new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "session-token")
end

describe AwsIam::Login do
  it "builds the iam login body" do
    body = AwsIam::Login.body(session_credentials, role: "web", server_id: "openbao.example", time: EXAMPLE_TIME)
    data = Hash(String, String).from_json(body)

    data.keys.sort!.should eq(%w[iam_http_request_method iam_request_body iam_request_headers iam_request_url role])
    data["role"].should eq("web")
    data["iam_http_request_method"].should eq("POST")
    decode(data, "iam_request_url").should eq("https://sts.amazonaws.com/")
    decode(data, "iam_request_body").should eq("Action=GetCallerIdentity&Version=2011-06-15")

    headers = Hash(String, Array(String)).from_json(decode(data, "iam_request_headers"))
    headers.keys.should eq(%w[Authorization Content-Type X-Amz-Date X-Amz-Security-Token X-Vault-Aws-Iam-Server-Id])
    headers["Content-Type"].should eq(["application/x-www-form-urlencoded; charset=utf-8"])
    headers["X-Amz-Date"].should eq(["20150830T123600Z"])
    headers["X-Amz-Security-Token"].should eq(["session-token"])
    headers["X-Vault-Aws-Iam-Server-Id"].should eq(["openbao.example"])
    headers["Authorization"].should eq([
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/sts/aws4_request, " \
      "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-vault-aws-iam-server-id, " \
      "Signature=c17c1b0294134087e814703930a83abb9391194416e9aa891ef21466504d2bf8",
    ])
  end

  it "signs what it sends" do
    data = AwsIam::Login.data(session_credentials, server_id: "openbao.example", time: EXAMPLE_TIME)
    sent = Hash(String, Array(String)).from_json(decode(data, "iam_request_headers"))
    headers = HTTP::Headers.new
    sent.each { |name, values| headers[name] = values unless name == "Authorization" }
    headers["Host"] = "sts.amazonaws.com"

    signer = AwsIam::Signer.new("us-east-1", "sts")
    canonical = signer.canonical_request("POST", URI.parse(decode(data, "iam_request_url")), headers, decode(data, "iam_request_body"))
    signature = signer.signature(session_credentials, signer.string_to_sign(canonical, EXAMPLE_TIME), EXAMPLE_TIME)
    sent["Authorization"][0].should end_with("Signature=#{signature}")
  end

  it "omits what was not given" do
    data = AwsIam::Login.data(EXAMPLE_CREDENTIALS, time: EXAMPLE_TIME)
    data.has_key?("role").should be_false
    headers = Hash(String, Array(String)).from_json(decode(data, "iam_request_headers"))
    headers.keys.should eq(%w[Authorization Content-Type X-Amz-Date])
    headers["Authorization"][0].should contain("SignedHeaders=content-type;host;x-amz-date,")
  end

  it "signs for a regional endpoint" do
    data = AwsIam::Login.data(EXAMPLE_CREDENTIALS, region: "eu-west-1", time: EXAMPLE_TIME)
    decode(data, "iam_request_url").should eq("https://sts.eu-west-1.amazonaws.com/")
    decode(data, "iam_request_headers").should contain("/20150830/eu-west-1/sts/aws4_request")
  end

  it "takes an explicit endpoint" do
    data = AwsIam::Login.data(EXAMPLE_CREDENTIALS, region: "eu-west-1", sts_url: "https://sts.example/", time: EXAMPLE_TIME)
    decode(data, "iam_request_url").should eq("https://sts.example/")
  end
end
