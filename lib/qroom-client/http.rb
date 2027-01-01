# frozen_string_literal: true

require "socket"
require "uri"

module Qroom
  # A minimal HTTP/1.1 client, standard library only.
  #
  # The room speaks plain HTTP/1.1 on one TCP listener, with Content-Length
  # bodies and no chunked encoding (docs/PROTOCOL.md section 1), so this is
  # enough to talk to it -- and it keeps the gem's runtime dependency count at
  # zero, which is the point of the gem.
  class Http
    # One response: the status, the headers, the body.
    Response = Struct.new(:status, :headers, :body) do
      def json
        require "json"
        JSON.parse(body)
      end
    end

    def initialize(host:, port:, timeout: 10)
      @host = host
      @port = port
      @timeout = timeout
    end

    def request(method, path, body: nil, headers: {})
      begin
        socket = TCPSocket.new(@host, @port)
        apply_timeout(socket, @timeout)
        socket.write(build_request(method, path, body, headers))
        raw = +"".b
        begin
          while (chunk = socket.readpartial(65_536))
            raw << chunk
          end
        rescue EOFError
          nil # the peer closed: that is the end of the response
        end
        parse_response(raw)
      rescue Errno::EAGAIN, Errno::ETIMEDOUT => e
        raise TransportError, "the room did not answer within #{@timeout}s"
      rescue SystemCallError, IOError, SocketError => e
        raise TransportError, "#{e.class}: #{e.message}"
      ensure
        begin
          socket.close
        rescue StandardError
          nil
        end
      end
    end

    private

    # A portable socket timeout: SO_RCVTIMEO / SO_SNDTIMEO work on every
    # Ruby this gem supports (IO#timeout= only exists from 3.2).
    def apply_timeout(socket, timeout)
      return if timeout.nil?

      timeval = [timeout, 0].pack("l_2")
      socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVTIMEO, timeval)
      socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_SNDTIMEO, timeval)
    end

    def build_request(method, path, body, headers)
      out = +""
      out << "#{method} #{path} HTTP/1.1\r\n"
      out << "Host: #{@host}:#{@port}\r\n"
      out << "User-Agent: qroom-client/#{Qroom::Client::VERSION}\r\n"
      out << "Accept: application/json\r\n"
      out << "Connection: close\r\n"
      headers.each { |key, value| out << "#{key}: #{value}\r\n" }
      if body
        out << "Content-Type: application/json\r\n"
        out << "Content-Length: #{body.b.bytesize}\r\n"
      end
      out << "\r\n"
      out << body.b if body
      out
    end

    def parse_response(raw)
      head, _, body = raw.partition("\r\n\r\n")
      lines = head.split("\r\n")
      status_line = lines.shift.to_s
      status = status_line.split(" ")[1].to_i
      headers = {}
      lines.each do |line|
        key, _, value = line.partition(":")
        headers[key.strip.downcase] = value.strip
      end
      Response.new(status, headers, body.dup.force_encoding(Encoding::UTF_8))
    end
  end
end