require "base64"
require "digest/sha256"
require "http/client"
require "json"
require "openssl/hmac"
require "uri"

module AwsIam
  VERSION = "0.1.0"

  class Error < Exception
  end
end

require "./aws_iam/credentials"
require "./aws_iam/credentials_provider"
require "./aws_iam/*"
