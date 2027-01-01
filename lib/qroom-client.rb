# frozen_string_literal: true

require_relative "qroom-client/version"
require_relative "qroom-client/errors"
require_relative "qroom-client/json"
require_relative "qroom-client/float_format"
require_relative "qroom-client/codec"
require_relative "qroom-client/chain"
require_relative "qroom-client/kat"
require_relative "qroom-client/http"
require_relative "qroom-client/receipt"
require_relative "qroom-client/client"

# qroom-client — a zero-dependency Ruby SDK for the qroom room kernel.
#
# The canon dialect is a contract, not a convenience: see Qroom::Chain for the
# byte-level port of crates/qroom-core and web/qroom-chain.js.
module Qroom
end
