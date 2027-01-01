# frozen_string_literal: true

module Qroom
  # The kernel's receipt (docs/PROTOCOL.md section 3).
  #
  #   { "ok": true,  "seq": 42, "result": { }, "error": null, "approval_required": null }
  #   { "ok": false, "seq": 41, "result": null,
  #     "error": { "code": "trial_stale", "message": "..." },
  #     "approval_required": null, "code": "trial_stale", "message": "..." }
  class Receipt
    attr_reader :status, :body

    def initialize(status, body)
      @status = status
      @body = body || {}
    end

    def ok?
      @body["ok"] == true
    end

    # The log sequence number AFTER the call.
    def seq
      @body["seq"]
    end

    def result
      @body["result"]
    end

    # The refusal code, when the call did not run.
    def code
      @body["code"] || @body.dig("error", "code")
    end

    # The refusal message, when the call did not run.
    def message
      @body["message"] || @body.dig("error", "message")
    end

    # The approval id a dangerous call is waiting for (HTTP 202).
    def approval_required
      @body["approval_required"]
    end

    def error
      @body["error"]
    end

    def to_h
      @body
    end

    def to_s
      ok? ? "ok seq=#{seq} result=#{result.inspect}" : "refused code=#{code} message=#{message}"
    end
  end
end