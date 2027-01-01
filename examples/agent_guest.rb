#!/usr/bin/env ruby
# frozen_string_literal: true

# An agent guest in a qroom.
#
#   QROOM_URL=http://127.0.0.1:8787 QROOM_CODE=123456 ruby examples/agent_guest.rb
#
# It pairs as an agent, reads the board, follows the room's log, fold-verifies
# the chain, and asks for a dangerous action -- WITHOUT approving it. The
# approval request is printed for a human to act on.
#
# Nothing is written to the room except the calls below. No daemon is started
# and nothing is bound: the script only talks to the room you point it at.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "qroom-client"

url = ENV.fetch("QROOM_URL", "http://127.0.0.1:8787")
code = ENV.fetch("QROOM_CODE")
name = ENV.fetch("QROOM_NAME", "guest-agent")
watch = Integer(ENV.fetch("QROOM_WATCH_SECONDS", "5"))

room = Qroom::Client.new(url)

puts "== pairing as #{name}"
session = room.pair(code: code, role: "agent", name: name)
puts "   session #{session['id']} role=#{session['role']} perms=#{(session['perms'] || []).join(',')}"

puts "== the board"
profile = room.call("board.profile")
if profile.ok?
  puts "   model=#{profile.result['model']} arch=#{profile.result['arch']} mcu=#{profile.result['mcu']}"
else
  puts "   refused: #{profile.code}"
end

puts "== the room's log"
logs = room.logs(since: 1)
events = logs["result"]["events"] || []
puts "   #{events.length} events, total=#{logs['result']['total']}"

puts "== fold-verifying the chain we just read"
verdict = room.verify_wire(events)
puts "   #{Qroom::Chain.format_verdict(verdict)}"
if verdict.broken?
  puts "   the chain is BROKEN at seq #{verdict.first_break.seq}: #{verdict.first_break.reason}"
  puts "   nothing after the break is trusted."
end

puts "== following for #{watch}s"
seen = 0
room.follow(since: events.last ? events.last["seq"] : nil, interval: 0.25, timeout: watch) do |event|
  seen += 1
  puts "   #{event['seq']} #{event['kind']} by #{event['actor']}"
end
puts "   #{seen} new events"

puts "== asking for a dangerous action (the agent does NOT approve anything)"
begin
  room.call("app.trial")
  puts "   the trial ran (this room is not gated, or the caller is an owner)"
rescue Qroom::ApprovalRequired => e
  puts "   approval #{e.approval_id} is waiting for the owner."
  puts "   ask the owner to decide it, then run the SAME call again:"
  puts "     owner.decide_approval(#{e.approval_id}, true)"
rescue Qroom::Refused => e
  puts "   refused: #{e.code} -- #{e.message}"
end

room.close_session
puts "== done"