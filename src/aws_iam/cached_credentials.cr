module AwsIam
  # Refetches `refresh_before` ahead of expiration. One fetch at a time across threads.
  # A failed refetch keeps serving credentials that have not expired yet.
  class CachedCredentials < CredentialsProvider
    @cached : Credentials?

    def initialize(@provider : CredentialsProvider, @refresh_before : Time::Span = 5.minutes,
                   @clock : Proc(Time) = -> { Time.utc })
      @mutex = Mutex.new
    end

    def fetch : Credentials?
      @mutex.synchronize do
        now = @clock.call
        cached = @cached
        return cached if cached && !cached.expires_within?(@refresh_before, now)

        begin
          @cached = @provider.fetch
        rescue ex : Error
          raise ex if cached.nil? || cached.expired?(now)
          cached
        end
      end
    end

    def clear : Nil
      @mutex.synchronize { @cached = nil }
    end
  end
end
