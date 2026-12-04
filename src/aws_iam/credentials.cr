module AwsIam
  struct Credentials
    getter access_key_id : String
    getter secret_access_key : String
    getter session_token : String?
    getter expiration : Time?

    def initialize(@access_key_id : String, @secret_access_key : String,
                   @session_token : String? = nil, @expiration : Time? = nil)
    end

    # True when they expire before `now + span`. Credentials without expiration never do.
    def expires_within?(span : Time::Span, now : Time = Time.utc) : Bool
      expiration = @expiration
      return false unless expiration

      expiration - span <= now
    end

    def expired?(now : Time = Time.utc) : Bool
      expires_within?(Time::Span.zero, now)
    end

    def inspect(io : IO) : Nil
      io << "#<AwsIam::Credentials access_key_id=" << @access_key_id
      io << " expiration=" << (@expiration || "never") << '>'
    end

    def to_s(io : IO) : Nil
      inspect(io)
    end
  end
end
