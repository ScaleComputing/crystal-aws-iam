require "spec"
require "http/server"
require "../src/aws_iam"

EXAMPLE_CREDENTIALS = AwsIam::Credentials.new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
EXAMPLE_TIME        = Time.utc(2015, 8, 30, 12, 36, 0)
