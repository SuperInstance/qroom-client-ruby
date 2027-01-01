# frozen_string_literal: true

module Qroom
  # Typed errors.
  #
  # A refusal is never swallowed: the kernel's refusal CODE travels with the
  # exception, so a caller can branch on it instead of parsing prose.

  # The base of everything this gem raises.
  class Error < StandardError; end

  # The room could not be reached.
  class TransportError < Error; end

  # The kernel refused the call. The refusal CODE is the kernel's own
  # (qroom docs/PROTOCOL.md sections 2, 3, 5, 6 and 11).
  class Refused < Error
    attr_reader :code, :status, :detail

    def initialize(code, message, status = nil, detail = nil)
      @code = code
      @status = status
      @detail = detail
      super(message.nil? || message.empty? ? code.to_s : message)
    end
  end

  # A dangerous call is waiting for the owner's approval (HTTP 202). The
  # client NEVER approves on its own: it surfaces the request and its id.
  class ApprovalRequired < Error
    attr_reader :approval_id, :code, :status

    def initialize(approval_id, code = "approval_required", message = nil, status = nil)
      @approval_id = approval_id
      @code = code
      @status = status
      super(message || "this call is waiting for approval #{approval_id}")
    end
  end

  # The chain could not be walked (a broken log is a verdict, not an error --
  # this is for input that could not be read at all).
  class ChainError < Error; end

  # The refusal codes the qroom kernel can return, with the source each one
  # comes from. The list is documentation, not a whitelist: Refused carries
  # whatever code the kernel sent.
  REFUSAL_CODES = {
    # docs/PROTOCOL.md section 6 -- a dangerous call waiting for the owner.
    "approval_required" => 202,
    # docs/PROTOCOL.md section 3 -- the receipt's status table.
    "unauthenticated" => 401,
    "forbidden" => 403,
    "approval_denied" => 403,
    "unknown_action" => 404,
    "not_found" => 404,
    "busy" => 409,
    "trial_in_progress" => 409,
    "locked" => 429,
    "io" => 500,
    "hal" => 500,
    "promote_failed" => 500,
    "rollback_failed" => 500,
    "shell_failed" => 500,
    "kernel_gone" => 500,
    "bad_args" => 400,
    "does_not_fit" => 400,
    "manifest_invalid" => 400,
    "sketch_invalid" => 400,
    # docs/PROTOCOL.md section 2 -- pairing.
    "bad_code" => 401,
    "bad_name" => 400,
    "perms_too_wide" => 400,
    "too_many" => 503,
    "bad_request" => 400,
    # docs/PROTOCOL.md section 5 -- gated acts on a zoo profile.
    "out_of_range" => 400,
    "no_pin" => 400,
    "unknown_stage" => 400,
    "latched" => 400,
    "key_required" => 400,
    "no_profile" => 400,
    "denied" => 400,
    # docs/PROTOCOL.md section 6 -- the approval gate.
    "already_decided" => 400,
    "expired" => 400,
    # docs/PROTOCOL.md section 11 -- the forge.
    "forge_deferred" => 400,
    "forge_refused" => 400,
    "no_model" => 400,
    "shell_disabled" => 400,
    # docs/PROTOCOL.md section 7.4 -- a stale trial.
    "trial_stale" => 400
  }.freeze
end