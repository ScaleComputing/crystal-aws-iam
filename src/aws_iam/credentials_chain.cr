module AwsIam
  # The first provider that is configured answers.
  class CredentialsChain < CredentialsProvider
    getter providers : Array(CredentialsProvider)

    def initialize(@providers : Array(CredentialsProvider))
    end

    def self.new(*providers : CredentialsProvider)
      new(providers.to_a.map(&.as(CredentialsProvider)))
    end

    def fetch : Credentials?
      @providers.each do |provider|
        credentials = provider.fetch
        return credentials if credentials
      end
    end
  end
end
