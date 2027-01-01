#!/usr/bin/env ruby
# frozen_string_literal: true

# A live-room smoke against a real qroomd.
#
#   ruby tools/live_smoke.rb --url http://127.0.0.1:8791 --state /tmp/qroom-smoke \
#                            --code 123456 --app ~/qroom-build/examples/blink.json
#
# pair -> install -> trial -> promote -> stage -> observe -> fold-verify the tail.
#
# The script starts NOTHING and binds NOTHING: it only talks to the room you
# point it at, over 127.0.0.1.
#
# The approval rule is exercised for real: the agent asks for a dangerous call,
# the client SURFACES the approval request (it never approves), an owner
# decides it, and the agent retries with the SAME arguments.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "json"
require "qroom-client"

options = { url: "http://127.0.0.1:8791", state: "/tmp/qroom-client-smoke", code: "123456",
            app: File.expand_path("~/qroom-build/examples/blink.json") }
until ARGV.empty?
  flag = ARGV.shift
  options[flag.sub(%r{\A--}, "").to_sym] = ARGV.shift
end

def say(step, detail = nil)
  puts format("%-14s %s", step, detail.to_s)
  $stdout.flush
end

url = options[:url]
state = options[:state]

health = Qroom::Client.new(url).health
say("health", "#{health['ok']} room=#{health['room']} version=#{health['version']} events=#{health['events']}")

# ---- the agent guest -------------------------------------------------------
agent = Qroom::Client.new(url)
session = agent.pair(code: options[:code], role: "agent", name: "gem-smoke")
say("pair(agent)", "session #{session['id']} role=#{session['role']} perms=#{(session['perms'] || []).join(',')}")

profile = agent.capabilities
say("capabilities", "model=#{profile.dig('result', 'model')} arch=#{profile.dig('result', 'arch')} " \
                    "mcu=#{profile.dig('result', 'mcu', 'name')}")

# ---- install (staging an app never runs it) --------------------------------
app = JSON.parse(File.read(options[:app]))
receipt = agent.install_app(app["manifest"], sketch: app["sketch"])
say("install", "ok=#{receipt.ok?} app=#{receipt.result && receipt.result['app']} " \
               "digest=#{receipt.result && receipt.result['digest']} next=#{receipt.result && receipt.result['next']}")

# ---- trial: the gate ------------------------------------------------------
approval_id = nil
begin
  receipt = agent.call("app.trial")
  say("trial", "ran directly (no gate)")
rescue Qroom::ApprovalRequired => e
  approval_id = e.approval_id
  say("trial", "SURFACED approval_required id=#{approval_id} (the client did NOT approve)")
end

# The pairing code rotates after every successful pairing; the owner reads the
# new one from the room's state directory -- the room's trust root.
rotated = File.read(File.join(state, "pairing.code")).strip
owner = Qroom::Client.new(url)
owner_session = owner.pair(code: rotated, role: "owner", name: "gem-owner")
say("pair(owner)", "session #{owner_session['id']} role=#{owner_session['role']}")

if approval_id
  decided = owner.decide_approval(approval_id, true)
  say("approval", "owner decided id=#{approval_id} approve=true ok=#{decided.ok?}")
  receipt = agent.call("app.trial")
  say("trial(retry)", "pass=#{receipt.result && receipt.result['pass']} " \
                      "cases=#{receipt.result && receipt.result['cases'] && receipt.result['cases'].length} " \
                      "duration_ms=#{receipt.result && receipt.result['duration_ms']}")
end

# ---- promote: the gate again ---------------------------------------------
begin
  agent.call("app.promote")
  say("promote", "ran directly")
rescue Qroom::ApprovalRequired => e
  say("promote", "SURFACED approval_required id=#{e.approval_id}")
  owner.decide_approval(e.approval_id, true)
  receipt = agent.call("app.promote")
  say("promote(retry)", "active=#{receipt.result && receipt.result['active']} " \
                        "previous=#{receipt.result && receipt.result['previous']}")
rescue Qroom::Refused => e
  say("promote", "refused #{e.code}: #{e.message}")
end

# ---- stage: the zoo profile's pipeline ------------------------------------
# The agent role has no `operate` permission, so the pipeline is the client's
# job. The refusal above is the typed-error path; this is the working path.
%w[task stage trial promote receipt].each do |stage|
  receipt = agent.call_receipt("pipeline.stage", { "stage" => stage, "note" => "gem smoke" })
  if receipt.ok?
    say("stage(#{stage})", "ok latched=#{receipt.result && receipt.result['latched']}")
  else
    say("stage(#{stage})", "refused #{receipt.code}: #{receipt.message}")
  end
end

client = Qroom::Client.new(url)
client_session = client.pair(code: File.read(File.join(state, "pairing.code")).strip, role: "client", name: "gem-client")
say("pair(client)", "session #{client_session['id']} perms=#{(client_session['perms'] || []).join(',')}")
%w[task stage].each do |stage|
  begin
    receipt = client.call("pipeline.stage", { "stage" => stage, "note" => "gem smoke" })
    say("stage(#{stage})", "ok latched=#{receipt.result && receipt.result['latched']} " \
                            "mcu=#{receipt.result && receipt.result['mcu']}")
  rescue Qroom::ApprovalRequired => e
    say("stage(#{stage})", "SURFACED approval_required id=#{e.approval_id}")
    owner.decide_approval(e.approval_id, true)
    receipt = client.call("pipeline.stage", { "stage" => stage, "note" => "gem smoke" })
    say("stage(#{stage},retry)", "ok latched=#{receipt.result && receipt.result['latched']}")
  rescue Qroom::Refused => e
    say("stage(#{stage})", "refused #{e.code}: #{e.message}")
  end
end

# ---- observe ---------------------------------------------------------------
vitals = agent.vitals
say("vitals", "band=#{vitals.dig('result', 'band')} severity=#{vitals.dig('result', 'severity')}")
mcu = agent.mcu_info
say("mcu", "state=#{mcu.dig('result', 'state')} active=#{mcu.dig('result', 'active')} " \
          "tick=#{mcu.dig('result', 'tick')}")
apps = agent.apps
say("apps", "active=#{apps.dig('result', 'active')} staged=#{apps.dig('result', 'staged')}")

# ---- follow the log -------------------------------------------------------
followed = []
agent.follow(since: nil, interval: 0.2, timeout: 2.0) { |event| followed << event }
say("follow", "#{followed.length} events, last=#{followed.last && followed.last['kind']}")

# ---- fold-verify the tail -------------------------------------------------
log = File.join(state, "events.log")
file_verdict = Qroom::Chain.walk_file_path(log)
say("verify(file)", Qroom::Chain.format_verdict(file_verdict))

wire_events = agent.logs["result"]["events"] || []
wire_verdict = agent.verify_wire(wire_events)
say("verify(wire)", Qroom::Chain.format_verdict(wire_verdict))

head = file_verdict.head_hex
say("heads", "file=#{head} wire=#{wire_verdict.head_hex} agree=#{head == wire_verdict.head_hex}")

agent.close_session
owner.close_session
client.close_session
say("done", "sessions closed")