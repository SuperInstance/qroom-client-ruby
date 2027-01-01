# frozen_string_literal: true

require "json"
require "uri"

require_relative "chain"
require_relative "errors"
require_relative "http"
require_relative "json"
require_relative "receipt"

module Qroom
  # A guest in a qroom.
  #
  #   client = Qroom::Client.new("http://127.0.0.1:8787")
  #   client.pair(code: "123456", role: "agent", name: "forge")
  #   client.call("board.profile")
  #   client.follow { |event| puts event["kind"] }
  #   Qroom::Chain.walk_file_path("state/events.log").verdict
  #
  # The approval rule is the point: a client NEVER approves on the owner's
  # behalf. A dangerous call that needs the owner raises ApprovalRequired with
  # the approval id, so the caller can show it to a human and ask again with
  # the SAME arguments (one grant, one call).
  class Client
    # The permissions the kernel knows, with the role ceiling they belong to
    # (docs/PROTOCOL.md section 2).
    PERMISSIONS = %w[read operate stage promote rollback logs workspace mcu_deploy
                      model_infer shell_exec manage].freeze

    # The roles the kernel knows.
    ROLES = %w[owner client agent].freeze

    attr_reader :token, :session

    # +url+ is the room's base URL, e.g. "http://127.0.0.1:8787".
    def initialize(url = "http://127.0.0.1:8787", timeout: 10)
      uri = URI.parse(url)
      raise ArgumentError, "only http:// rooms are supported, got #{url}" unless uri.scheme == "http"

      @http = Http.new(host: uri.host, port: uri.port || 80, timeout: timeout)
      @base = uri.path.to_s.sub(%r{/\z}, "")
      @token = nil
      @session = nil
    end

    # The room's public health. No token needed.
    def health
      get("/health", authenticated: false)
    end

    # Pair this session with the room.
    #
    # +code+ is the six-digit pairing code (the room's trust root -- whoever
    # can read it can pair as owner). +role+ is owner, client or agent;
    # +want+ narrows the role's permissions and can never widen them.
    #
    # The code ROTATES after every successful pairing, so read the new one
    # from the room's state directory if you need it again.
    def pair(code:, role: "client", name: "client", want: nil)
      body = { "code" => code, "role" => role, "name" => name }
      body["want"] = want if want
      response = post("/session", body, authenticated: false)
      document = parse_body(response)
      unless response.status == 201
        raise Refused.new(document["code"] || "bad_request", document["message"], response.status, document)
      end

      @token = document["token"]
      @session = document["session"]
    end

    # Close this session.
    def close_session
      receipt = request("DELETE", "/session")
      receipt
    end

    # Call any room action. Raises Refused / ApprovalRequired on a refusal.
    def call(action, args = nil)
      body = { "action" => action }
      body["args"] = args unless args.nil?
      receipt = request("POST", "/rpc", body)
      raise_for(receipt)
      receipt
    end

    # Call an action and take the receipt as it is -- no exception on refusal.
    def call_receipt(action, args = nil)
      body = { "action" => action }
      body["args"] = args unless args.nil?
      request("POST", "/rpc", body)
    end

    def capabilities
      get("/capabilities")
    end

    def snapshot
      get("/room")
    end

    def action_table
      get("/actions")
    end

    def vitals
      get("/vitals")
    end

    def mcu_info
      get("/mcu")
    end

    def apps
      get("/apps")
    end

    def approvals
      get("/approvals")
    end

    # The room's event log. Each event carries its chain hash, so the result
    # can be fold-verified with Qroom::Chain.walk_wire.
    #
    # NOTE: the kernel's log.read treats `since` as a SKIP COUNT, not a sequence
    # number: `since: 1` drops seq 1. With no `since` the whole log comes back.
    def logs(since: nil, limit: nil)
      query = []
      query << "since=#{since}" if since
      query << "limit=#{limit}" if limit
      path = "/logs#{query.empty? ? '' : "?#{query.join('&')}"}"
      get(path)
    end

    # Stage an app. Staging never runs it.
    def install_app(manifest, sketch: nil)
      body = { "manifest" => manifest }
      body["sketch"] = sketch if sketch
      receipt = request("POST", "/apps", body)
      raise_for(receipt)
      receipt
    end

    # Dangerous: waits for the owner unless this session is one.
    def trial_app
      receipt = request("POST", "/apps/trial", nil)
      raise_for(receipt)
      receipt
    end

    # Dangerous: waits for the owner unless this session is one.
    def promote_app
      receipt = request("POST", "/apps/promote", nil)
      raise_for(receipt)
      receipt
    end

    # Dangerous: waits for the owner unless this session is one.
    def rollback_app(reason: nil)
      body = reason.nil? ? nil : { "reason" => reason }
      receipt = request("POST", "/apps/rollback", body)
      raise_for(receipt)
      receipt
    end

    # Decide an approval. Needs the manage permission (an owner).
    def decide_approval(id, approve)
      receipt = request("POST", "/approvals/#{id}", { "approve" => approve })
      raise_for(receipt)
      receipt
    end

    # Follow the room's event log, yielding each new event as it appears.
    #
    # Polls the room's log.read endpoint; the events it yields carry their
    # chain hash, so a follower can verify the chain as it goes.
    def follow(since: nil, interval: 0.25, timeout: nil, &block)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      cursor = since
      loop do
        result = logs(since: cursor)
        events = result["result"]["events"] || result["events"] || []
        events.each do |event|
          cursor = event["seq"]
          block.call(event)
        end
        break if timeout && (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) > timeout

        sleep(interval)
      end
      cursor
    end

    # Verify the room's event log with the kernel's own dialect.
    def verify_log(path)
      Chain.walk_file_path(path)
    end

    # Verify a live tail (the events a log.read returned).
    def verify_wire(events, head: nil, from_seq: nil)
      Chain.walk_wire(events, head: head, from_seq: from_seq)
    end

    private

    def get(path, authenticated: true)
      response = @http.request("GET", "#{@base}#{path}", headers: auth_headers(authenticated))
      document = parse_body(response)
      return document if response.status == 200

      raise Refused.new(document["code"] || "bad_request", document["message"], response.status, document)
    end

    def post(path, body, authenticated: true)
      @http.request("POST", "#{@base}#{path}", body: Json.canonical(body), headers: auth_headers(authenticated))
    end

    def request(method, path, body = nil)
      response = @http.request(method, "#{@base}#{path}",
                               body: body && Json.canonical(body),
                               headers: auth_headers(true))
      Receipt.new(response.status, parse_body(response))
    end

    def auth_headers(authenticated = true)
      return {} unless authenticated
      return {} if @token.nil?

      { "Authorization" => "Bearer #{@token}" }
    end

    def parse_body(response)
      return {} if response.body.nil? || response.body.empty?

      begin
        JSON.parse(response.body)
      rescue JSON::ParserError => e
        raise TransportError, "the room sent a body that is not JSON: #{e.message}"
      end
    end

    def raise_for(receipt)
      return receipt if receipt.ok?

      if receipt.approval_required
        raise ApprovalRequired.new(receipt.approval_required, receipt.code, receipt.message, receipt.status)
      end

      raise Refused.new(receipt.code, receipt.message, receipt.status, receipt.body)
    end
  end
end