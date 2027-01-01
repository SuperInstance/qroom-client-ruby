# frozen_string_literal: true

require_relative "test_helper"

require "socket"

# A tiny fake room: the kernel's HTTP dialect, canned receipts.
#
# It speaks the real wire (HTTP/1.1, Content-Length, a JSON receipt) so the
# client is exercised over a real socket -- the transport, the receipt shape,
# the refusal mapping and the approval rule are all under test.
#
# POST /session is answered with a pairing receipt; every other request goes
# to the block the test supplies.
class FakeRoom
  PAIRING = [201, JSON.generate({ "session" => { "id" => 3, "name" => "forge", "role" => "agent" },
                                  "token" => "tok-123" })].freeze

  attr_reader :port, :requests

  def initialize(pairing: PAIRING, &handler)
    @pairing = pairing
    @handler = handler
    @requests = []
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @thread = Thread.new { serve }
  end

  def stop
    @thread&.kill
    @server&.close
  end

  def url
    "http://127.0.0.1:#{port}"
  end

  private

  def serve
    loop do
      socket = @server.accept
      request = read_request(socket)
      @requests << request
      status, body = if request[:method] == "POST" && request[:path] == "/session"
                       @pairing
                     else
                       @handler.call(request)
                     end
      socket.write("HTTP/1.1 #{status} OK\r\nContent-Type: application/json\r\n" \
                   "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
      socket.close
    end
  rescue IOError, Errno::EBADF
    nil
  end

  def read_request(socket)
    buffer = +""
    buffer << socket.readpartial(4096) until buffer.include?("\r\n\r\n")
    head, _, rest = buffer.partition("\r\n\r\n")
    lines = head.split("\r\n")
    method, path, = lines.first.split(" ")
    headers = {}
    lines[1..].each do |line|
      key, _, value = line.partition(":")
      headers[key.strip.downcase] = value.strip
    end
    body = rest.dup
    if (length = headers["content-length"])
      length = length.to_i
      body << socket.read(length - body.bytesize).to_s while body.bytesize < length
    end
    { method: method, path: path, headers: headers, body: body }
  end
end

# The client surface: pairing, calls, typed refusals, the approval rule.
class TestClient < Minitest::Test
  def test_pairing_returns_the_session_and_keeps_the_token
    room = FakeRoom.new { |_request| [404, "{}"] }
    client = Qroom::Client.new(room.url)
    session = client.pair(code: "123456", role: "agent", name: "forge")

    assert_equal 3, session["id"]
    assert_equal "tok-123", client.token
    assert_equal "forge", JSON.parse(room.requests.first[:body])["name"]
    assert_equal "agent", JSON.parse(room.requests.first[:body])["role"]
    assert_equal "123456", JSON.parse(room.requests.first[:body])["code"]
  ensure
    room&.stop
  end

  def test_a_refusal_becomes_a_typed_error_with_the_code
    room = FakeRoom.new do |_request|
      [400, JSON.generate({ "ok" => false, "seq" => 7, "result" => nil,
                            "error" => { "code" => "out_of_range", "message" => "duty 300 is out of range" },
                            "code" => "out_of_range", "message" => "duty 300 is out of range" })]
    end
    client = Qroom::Client.new(room.url)
    client.pair(code: "123456")

    error = assert_raises(Qroom::Refused) { client.call("hal.pwm", { "pin" => "D2", "duty" => 300 }) }
    assert_equal "out_of_range", error.code
    assert_equal "duty 300 is out of range", error.message
    assert_equal 400, error.status
  ensure
    room&.stop
  end

  # The client NEVER approves on the owner's behalf: it surfaces the request.
  def test_a_dangerous_call_raises_approval_required
    room = FakeRoom.new do |_request|
      [202, JSON.generate({ "ok" => false, "seq" => 9, "result" => nil,
                            "error" => { "code" => "approval_required", "message" => "waiting for the owner" },
                            "approval_required" => 4, "code" => "approval_required",
                            "message" => "waiting for the owner" })]
    end
    client = Qroom::Client.new(room.url)
    client.pair(code: "123456")

    error = assert_raises(Qroom::ApprovalRequired) { client.call("app.trial") }
    assert_equal 4, error.approval_id
    assert_equal "approval_required", error.code
  ensure
    room&.stop
  end

  def test_a_refused_call_can_be_taken_as_a_receipt_instead
    room = FakeRoom.new do |_request|
      [403, JSON.generate({ "ok" => false, "seq" => 2, "result" => nil,
                            "code" => "approval_denied", "message" => "the owner said no" })]
    end
    client = Qroom::Client.new(room.url)
    client.pair(code: "123456")

    receipt = client.call_receipt("app.promote")
    refute receipt.ok?
    assert_equal "approval_denied", receipt.code
  ensure
    room&.stop
  end

  def test_the_bearer_token_is_sent_on_authenticated_calls
    room = FakeRoom.new do |_request|
      [200, JSON.generate({ "ok" => true, "seq" => 1, "result" => { "model" => "sim" } })]
    end
    client = Qroom::Client.new(room.url)
    client.pair(code: "123456")
    client.call("board.profile")

    rpc = room.requests.last
    assert_equal "POST", rpc[:method]
    assert_equal "/rpc", rpc[:path]
    assert_equal "Bearer tok-123", rpc[:headers]["authorization"]
    assert_equal "board.profile", JSON.parse(rpc[:body])["action"]
  ensure
    room&.stop
  end

  def test_logs_are_read_and_can_be_fold_verified
    events = [
      { "seq" => 1, "ms" => 5, "t" => "2027-01-01T00:00:00.005Z", "kind" => "room.open",
        "actor" => "system", "data" => {}, "hash" => "0" * 64 }
    ]
    room = FakeRoom.new do |_request|
      [200, JSON.generate({ "ok" => true, "seq" => 1,
                            "result" => { "events" => events, "from" => 1, "to" => 1, "total" => 1 } })]
    end
    client = Qroom::Client.new(room.url)
    client.pair(code: "123456")
    result = client.logs(since: 1)

    assert_equal 1, result["result"]["events"].length
    verdict = client.verify_wire(result["result"]["events"])
    assert_equal "BROKEN", verdict.verdict
    assert_equal "hash mismatch: the line or an earlier one was changed", verdict.reason
  ensure
    room&.stop
  end

  def test_a_dead_room_is_a_transport_error
    client = Qroom::Client.new("http://127.0.0.1:1", timeout: 2)
    assert_raises(Qroom::TransportError) { client.health }
  end

  def test_the_refusal_codes_are_documented
    %w[approval_required approval_denied latched key_required out_of_range no_pin
       unknown_stage no_profile].each do |code|
      assert_includes Qroom::REFUSAL_CODES.keys, code
    end
  end
end